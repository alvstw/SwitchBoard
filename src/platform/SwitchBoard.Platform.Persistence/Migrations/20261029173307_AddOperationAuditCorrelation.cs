using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace SwitchBoard.Platform.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddOperationAuditCorrelation : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<int>(
                name: "encoding_version",
                table: "control_audit_entries",
                type: "INTEGER",
                nullable: false,
                defaultValue: 1);

            migrationBuilder.AddColumn<Guid>(
                name: "operation_id",
                table: "control_audit_entries",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "request_id",
                table: "control_audit_entries",
                type: "TEXT",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "encoding_version",
                table: "control_audit_entries");

            migrationBuilder.DropColumn(
                name: "operation_id",
                table: "control_audit_entries");

            migrationBuilder.DropColumn(
                name: "request_id",
                table: "control_audit_entries");
        }
    }
}
