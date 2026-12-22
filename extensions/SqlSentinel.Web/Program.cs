using Microsoft.AspNetCore.DataProtection;
using SqlSentinel.Web;

const int port = 5181;
var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    // The published directory also contains the web assets.
    ContentRootPath = AppContext.BaseDirectory
});
builder.WebHost.PreferHostingUrls(false);
builder.WebHost.ConfigureKestrel(options =>
{
    options.Configure(new ConfigurationBuilder().Build());
    options.Listen(System.Net.IPAddress.Loopback, port);
    options.AddServerHeader = false;
    options.Limits.MaxRequestBodySize = 4096;
});
builder.Services.AddRazorPages();
builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
builder.Services.AddAntiforgery(options => options.Cookie.Name = "SqlSentinel.Web.Antiforgery");
builder.Services.Configure<HostOptions>(options => options.ShutdownTimeout = TimeSpan.FromSeconds(20));
builder.Services.AddSingleton(new Rc1Runner(Environment.GetEnvironmentVariable("SQL_SENTINEL_WEB_HOME")));
builder.Services.AddSingleton<AnalysisJob>();
builder.Services.AddHostedService(services => services.GetRequiredService<AnalysisJob>());

var app = builder.Build();
app.Use(async (context, next) =>
{
    var response = context.Response;
    response.Headers.CacheControl = "no-store";
    response.Headers.XContentTypeOptions = "nosniff";
    response.Headers["Referrer-Policy"] = "no-referrer";
    response.Headers.ContentSecurityPolicy =
        "default-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
    if (!context.Request.Host.Host.Equals("127.0.0.1", StringComparison.Ordinal))
    {
        response.StatusCode = StatusCodes.Status400BadRequest;
        return;
    }

    if (HttpMethods.IsPost(context.Request.Method) &&
        !string.Equals(context.Request.ContentType?.Split(';', 2)[0], "application/x-www-form-urlencoded",
            StringComparison.OrdinalIgnoreCase))
    {
        response.StatusCode = StatusCodes.Status415UnsupportedMediaType;
        return;
    }

    await next(context);
});
app.UseStaticFiles();
app.MapRazorPages();
app.Run();
