namespace ShopSphere.Modules.Identity.Domain;

public static class Roles
{
    public const string Customer = "Customer";
    public const string Seller = "Seller";
    public const string Admin = "Admin";

    public static readonly string[] All = [Customer, Seller, Admin];
}
