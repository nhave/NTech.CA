using Microsoft.EntityFrameworkCore;
using NTech.CA.Models.Database;

namespace NTech.CA.Database
{
    public class AppDbContext : DbContext
    {
        public AppDbContext(DbContextOptions<AppDbContext> options) : base(options) { }

        public DbSet<RootCaEntity> RootCas { get; set; }
        public DbSet<CertificateEntity> Certificates { get; set; }

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
        }
    }
}
