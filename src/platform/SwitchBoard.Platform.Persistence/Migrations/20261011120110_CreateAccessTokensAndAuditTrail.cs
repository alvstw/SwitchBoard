using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace SwitchBoard.Platform.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class CreateAccessTokensAndAuditTrail : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "access_tokens",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "TEXT", nullable: false),
                    name = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    permissions = table.Column<int>(type: "INTEGER", nullable: false),
                    secret_digest = table.Column<byte[]>(type: "BLOB", maxLength: 32, nullable: false),
                    issued_at = table.Column<long>(type: "INTEGER", nullable: false),
                    expires_at = table.Column<long>(type: "INTEGER", nullable: true),
                    revoked_at = table.Column<long>(type: "INTEGER", nullable: true),
                    last_used_at = table.Column<long>(type: "INTEGER", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_access_tokens", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "control_audit_chain_end",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    sequence = table.Column<long>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_control_audit_chain_end", x => x.id);
                    table.CheckConstraint("CK_control_audit_chain_end_only_one", "id = 1");
                    table.CheckConstraint("CK_control_audit_chain_end_sequence_is_a_number", "typeof(sequence) = 'integer' AND sequence >= 1");
                });

            migrationBuilder.CreateTable(
                name: "control_audit_chain_start",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    sequence = table.Column<long>(type: "INTEGER", nullable: false),
                    link = table.Column<byte[]>(type: "BLOB", maxLength: 32, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_control_audit_chain_start", x => x.id);
                    table.CheckConstraint("CK_control_audit_chain_start_link_is_a_link", "typeof(link) = 'blob' AND length(link) = 32");
                    table.CheckConstraint("CK_control_audit_chain_start_only_one", "id = 1");
                    table.CheckConstraint("CK_control_audit_chain_start_sequence_is_a_number", "typeof(sequence) = 'integer' AND sequence >= 1");
                });

            migrationBuilder.CreateTable(
                name: "control_audit_entries",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "TEXT", nullable: false),
                    occurred_at = table.Column<long>(type: "INTEGER", nullable: false),
                    actor_kind = table.Column<int>(type: "INTEGER", nullable: false),
                    actor_token_id = table.Column<Guid>(type: "TEXT", nullable: true),
                    actor_name = table.Column<string>(type: "TEXT", maxLength: 128, nullable: false),
                    action = table.Column<int>(type: "INTEGER", nullable: false),
                    target = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                    previous_value = table.Column<string>(type: "TEXT", maxLength: 256, nullable: true),
                    requested_value = table.Column<string>(type: "TEXT", maxLength: 256, nullable: true),
                    outcome = table.Column<int>(type: "INTEGER", nullable: false),
                    reason = table.Column<string>(type: "TEXT", maxLength: 512, nullable: true),
                    link = table.Column<byte[]>(type: "BLOB", maxLength: 32, nullable: false),
                    sequence = table.Column<long>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_control_audit_entries", x => x.id);
                    table.CheckConstraint("CK_control_audit_entries_link_is_a_link", "typeof(link) = 'blob' AND length(link) = 32");
                    table.CheckConstraint("CK_control_audit_entries_sequence_is_a_number", "typeof(sequence) = 'integer' AND sequence >= 1");
                });

            migrationBuilder.CreateIndex(
                name: "IX_control_audit_entries_sequence",
                table: "control_audit_entries",
                column: "sequence",
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "access_tokens");

            migrationBuilder.DropTable(
                name: "control_audit_chain_end");

            migrationBuilder.DropTable(
                name: "control_audit_chain_start");

            migrationBuilder.DropTable(
                name: "control_audit_entries");
        }
    }
}
