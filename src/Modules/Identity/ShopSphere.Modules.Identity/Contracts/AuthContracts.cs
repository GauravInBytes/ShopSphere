using System.ComponentModel.DataAnnotations;

namespace ShopSphere.Modules.Identity.Contracts;

public sealed class RegisterRequest
{
    [Required, EmailAddress, MaxLength(256)] public string Email { get; init; } = default!;
    [Required, MinLength(8), MaxLength(128)] public string Password { get; init; } = default!;
    [Required, MaxLength(100)] public string FirstName { get; init; } = default!;
    [Required, MaxLength(100)] public string LastName { get; init; } = default!;
}

public sealed class LoginRequest
{
    [Required, EmailAddress] public string Email { get; init; } = default!;
    [Required] public string Password { get; init; } = default!;
}

public sealed record UserDto(Guid Id, string Email, string FirstName, string LastName, IReadOnlyList<string> Roles);

public sealed record AuthResponse(string AccessToken, DateTime ExpiresAtUtc, UserDto User);