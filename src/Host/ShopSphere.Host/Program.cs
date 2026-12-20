using Scalar.AspNetCore;
using ShopSphere.Modules.Identity;

var builder = WebApplication.CreateBuilder(args);

builder.Services
    .AddControllers()
    .AddApplicationPart(IdentityModule.Assembly);

builder.Services.AddOpenApi();

builder.Services.AddIdentityModule(
    builder.Configuration,
    applyMigrationsOnStartup: builder.Environment.IsDevelopment());

builder.Services.AddAuthorization();

var app = builder.Build();

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
    app.MapScalarApiReference();
}

app.UseHttpsRedirection();

app.UseAuthentication();
app.UseAuthorization();

app.MapControllers();

app.Run();