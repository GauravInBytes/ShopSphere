using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using ShopSphere.Modules.Identity.Authentication;
using ShopSphere.Modules.Identity.Contracts;
using ShopSphere.Modules.Identity.Domain;
using ShopSphere.Modules.Identity.Persistence;
using System.Security.Claims;

namespace ShopSphere.Modules.Identity.Api;

[ApiController]
[Route("api/auth")]
public sealed class AuthController(
    UserManager<ApplicationUser> userManager,
    SignInManager<ApplicationUser> signInManager,
    IdentityModuleDbContext db,
    ITokenService tokens,
    IOptions<JwtOptions> jwtOptions) : ControllerBase
{
    private const string RefreshCookieName = "refresh_token";
    private const string RefreshCookiePath = "/api/auth";
    private readonly JwtOptions _jwt = jwtOptions.Value;

    [HttpPost("register")]
    public async Task<ActionResult<AuthResponse>> Register(RegisterRequest request, CancellationToken ct)
    {
        var user = new ApplicationUser
        {
            UserName = request.Email,
            Email = request.Email,
            FirstName = request.FirstName,
            LastName = request.LastName
        };

        var result = await userManager.CreateAsync(user, request.Password);
        if (!result.Succeeded)
            return ValidationProblem(ToProblem(result));

        // Everyone who self-registers is a Customer. Never accept a role from the client.
        await userManager.AddToRoleAsync(user, Roles.Customer);

        return Ok(await IssueTokensAsync(user, replaced: null, ct));
    }

    [HttpPost("login")]
    public async Task<ActionResult<AuthResponse>> Login(LoginRequest request, CancellationToken ct)
    {
        var user = await userManager.FindByEmailAsync(request.Email);
        if (user is null)
            return InvalidCredentials();

        var result = await signInManager.CheckPasswordSignInAsync(user, request.Password, lockoutOnFailure: true);
        if (!result.Succeeded)
            return InvalidCredentials();

        return Ok(await IssueTokensAsync(user, replaced: null, ct));
    }

    [HttpPost("refresh")]
    public async Task<ActionResult<AuthResponse>> Refresh(CancellationToken ct)
    {
        if (!Request.Cookies.TryGetValue(RefreshCookieName, out var raw) || string.IsNullOrWhiteSpace(raw))
            return Unauthorized();

        var hash = tokens.Hash(raw);
        var stored = await db.RefreshTokens.SingleOrDefaultAsync(t => t.TokenHash == hash, ct);
        if (stored is null)
        {
            ClearRefreshCookie();
            return Unauthorized();
        }

        if (stored.RevokedAtUtc is not null)
        {
            // A rotated-out token is being reused: possible theft. End all sessions for this user.
            await db.RefreshTokens
                .Where(t => t.UserId == stored.UserId && t.RevokedAtUtc == null)
                .ExecuteUpdateAsync(s => s.SetProperty(t => t.RevokedAtUtc, DateTime.UtcNow), ct);
            ClearRefreshCookie();
            return Unauthorized();
        }

        if (stored.ExpiresAtUtc <= DateTime.UtcNow)
        {
            ClearRefreshCookie();
            return Unauthorized();
        }

        var user = await userManager.FindByIdAsync(stored.UserId.ToString());
        if (user is null || await userManager.IsLockedOutAsync(user))
        {
            ClearRefreshCookie();
            return Unauthorized();
        }

        return Ok(await IssueTokensAsync(user, replaced: stored, ct));
    }

    [HttpPost("logout")]
    public async Task<IActionResult> Logout(CancellationToken ct)
    {
        if (Request.Cookies.TryGetValue(RefreshCookieName, out var raw) && !string.IsNullOrWhiteSpace(raw))
        {
            var hash = tokens.Hash(raw);
            await db.RefreshTokens
                .Where(t => t.TokenHash == hash && t.RevokedAtUtc == null)
                .ExecuteUpdateAsync(s => s.SetProperty(t => t.RevokedAtUtc, DateTime.UtcNow), ct);
        }

        ClearRefreshCookie();
        return NoContent();
    }

    [Authorize]
    [HttpGet("me")]
    public async Task<ActionResult<UserDto>> Me()
    {
        var id = User.FindFirstValue("sub");
        var user = id is null ? null : await userManager.FindByIdAsync(id);
        if (user is null)
            return Unauthorized();

        return Ok(ToDto(user, await userManager.GetRolesAsync(user)));
    }

    // ---------- helpers ----------

    private async Task<AuthResponse> IssueTokensAsync(ApplicationUser user, RefreshToken? replaced, CancellationToken ct)
    {
        var roles = await userManager.GetRolesAsync(user);
        var access = tokens.CreateAccessToken(user, roles);
        var refresh = tokens.CreateRefreshToken();

        var now = DateTime.UtcNow;
        var refreshExpires = now.AddDays(_jwt.RefreshTokenDays);

        db.RefreshTokens.Add(new RefreshToken
        {
            Id = Guid.NewGuid(),
            UserId = user.Id,
            TokenHash = refresh.Hash,
            CreatedAtUtc = now,
            ExpiresAtUtc = refreshExpires
        });

        if (replaced is not null)
        {
            replaced.RevokedAtUtc = now;
            replaced.ReplacedByTokenHash = refresh.Hash;
        }

        await db.SaveChangesAsync(ct);

        Response.Cookies.Append(RefreshCookieName, refresh.Value, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Strict,
            Expires = refreshExpires,
            Path = RefreshCookiePath
        });

        return new AuthResponse(access.Value, access.ExpiresAtUtc, ToDto(user, roles));
    }

    private void ClearRefreshCookie() =>
        Response.Cookies.Delete(RefreshCookieName, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Strict,
            Path = RefreshCookiePath
        });

    private ObjectResult InvalidCredentials() =>
        Problem(statusCode: StatusCodes.Status401Unauthorized, title: "Invalid email or password.");

    private static UserDto ToDto(ApplicationUser user, IEnumerable<string> roles) =>
        new(user.Id, user.Email!, user.FirstName, user.LastName, roles.ToList());

    private static ValidationProblemDetails ToProblem(IdentityResult result) =>
        new(result.Errors
            .GroupBy(e => e.Code)
            .ToDictionary(g => g.Key, g => g.Select(e => e.Description).ToArray()));
}