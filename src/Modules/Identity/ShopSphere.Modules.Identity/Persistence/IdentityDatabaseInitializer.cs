using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using ShopSphere.Modules.Identity.Domain;

namespace ShopSphere.Modules.Identity.Persistence;

// Runs when the app actually starts (not when EF tooling builds the host).
internal sealed class IdentityDatabaseInitializer(IServiceProvider services, bool applyMigrations) : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        using var scope = services.CreateScope();

        if (applyMigrations)
        {
            var db = scope.ServiceProvider.GetRequiredService<IdentityModuleDbContext>();
            await db.Database.MigrateAsync(cancellationToken);
        }

        var roleManager = scope.ServiceProvider.GetRequiredService<RoleManager<IdentityRole<Guid>>>();
        foreach (var role in Roles.All)
        {
            if (!await roleManager.RoleExistsAsync(role))
                await roleManager.CreateAsync(new IdentityRole<Guid>(role));
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}