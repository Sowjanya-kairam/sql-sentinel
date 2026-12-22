using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http.Features;
using SqlSentinel.Web.Impact;
using SqlSentinel.Web;

if (args is ["--impact-worker", var procedureId])
    return await ImpactWorker.ExecuteAsync(procedureId);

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
builder.Services.Configure<FormOptions>(options =>
{
    options.MemoryBufferThreshold = ImpactCatalog.UploadLimit;
    options.MultipartBodyLengthLimit = ImpactCatalog.UploadLimit;
    options.ValueCountLimit = 4;
    options.ValueLengthLimit = 4096;
    options.MultipartHeadersLengthLimit = 4096;
});
builder.Services.AddSingleton(new ImpactCatalog(Environment.GetEnvironmentVariable("SQL_SENTINEL_WEB_HOME")
    ?? throw new InvalidOperationException("Prepare the qualified RC1 preview inputs first.")));
builder.Services.AddSingleton<ImpactProcess>();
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

    if (HttpMethods.IsPost(context.Request.Method))
    {
        string? mediaType = context.Request.ContentType?.Split(';', 2)[0];
        bool validation = context.Request.Path.Equals("/Impact", StringComparison.OrdinalIgnoreCase) &&
            context.Request.Query["handler"] == "Validate";
        if (!string.Equals(mediaType, validation ? "multipart/form-data" : "application/x-www-form-urlencoded",
            StringComparison.OrdinalIgnoreCase))
        {
            response.StatusCode = StatusCodes.Status415UnsupportedMediaType;
            return;
        }

        if (validation)
        {
            const int requestLimit = ImpactCatalog.UploadLimit + 8192;
            if (context.Request.ContentLength > requestLimit)
            {
                response.StatusCode = StatusCodes.Status413PayloadTooLarge;
                return;
            }
            if (context.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } limit)
                limit.MaxRequestBodySize = requestLimit;
        }
    }

    await next(context);
});
app.UseStaticFiles();
app.MapRazorPages();
app.Run();
return 0;
