using Microsoft.AspNetCore.Builder;
using Microsoft.EntityFrameworkCore;
using NTech.CA.Components;
using NTech.CA.Database;
using NTech.CA.Services;

namespace NTech.CA
{
    public class Program
    {
        public static void Main(string[] args)
        {
            var builder = WebApplication.CreateBuilder(args);

            builder.Services.AddDbContext<AppDbContext>(options =>
            {
                options.UseNpgsql(builder.Configuration.GetConnectionString("DefaultConnection"));
            });

            // Add Swagger services.
            builder.Services.AddEndpointsApiExplorer();
            builder.Services.AddSwaggerGen();

            // Add Blazor Bootstrap services.
            builder.Services.AddBlazorBootstrap();

            // Add services to the container.
            builder.Services.AddRazorComponents()
                .AddInteractiveServerComponents();

            // Add Controllers.
            builder.Services.AddControllers();

            builder.Services.AddScoped<CertificateService>();
            builder.Services.AddScoped<AuthorityService>();

            // Options til CA-generation (kan også læses fra appsettings.json)
            builder.Services.Configure<RootCaBootstrapOptions>(
                builder.Configuration.GetSection("RootCA"));

            // Registrér hosted service
            builder.Services.AddHostedService<RootCaBootstrapService>();

            var app = builder.Build();

            // Configure the HTTP request pipeline.
            if (!app.Environment.IsDevelopment())
            {
                app.UseExceptionHandler("/Error");
                // The default HSTS value is 30 days. You may want to change this for production scenarios, see https://aka.ms/aspnetcore-hsts.
                app.UseHsts();
            }

            if (app.Environment.IsDevelopment())
            {
                app.UseSwagger();
                app.UseSwaggerBootstrap(c =>
                {
                    c.SwaggerEndpoint("/swagger/v1/swagger.json", "CA API");
                    c.RoutePrefix = "swagger";
                });
            }

            app.UseHttpsRedirection();

            app.UseAntiforgery();

            app.MapStaticAssets();
            app.MapRazorComponents<App>()
                .AddInteractiveServerRenderMode();

            app.MapControllers();

            app.Run();
        }
    }
}
