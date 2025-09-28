using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace NTech.CA.Migrations
{
    /// <inheritdoc />
    public partial class CaNameAndDescription : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "Description",
                table: "RootCas",
                type: "text",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Name",
                table: "RootCas",
                type: "text",
                nullable: false,
                defaultValue: "");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "Description",
                table: "RootCas");

            migrationBuilder.DropColumn(
                name: "Name",
                table: "RootCas");
        }
    }
}
