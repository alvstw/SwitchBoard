using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace SwitchBoard.Machine.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class BoundMachineBaselineTextsWhole : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "CK_machine_baseline_set_approved_by_is_a_name",
                table: "machine_baseline_set");

            migrationBuilder.DropCheckConstraint(
                name: "CK_machine_baseline_set_approved_on_is_a_version",
                table: "machine_baseline_set");

            migrationBuilder.DropCheckConstraint(
                name: "CK_machine_baseline_set_id_is_a_uuid",
                table: "machine_baseline_set");

            migrationBuilder.DropCheckConstraint(
                name: "CK_machine_baseline_member_fingerprint_is_a_digest",
                table: "machine_baseline_member");

            migrationBuilder.DropCheckConstraint(
                name: "CK_machine_baseline_member_id_is_a_uuid",
                table: "machine_baseline_member");

            migrationBuilder.DropCheckConstraint(
                name: "CK_machine_baseline_member_identity_is_bounded",
                table: "machine_baseline_member");

            migrationBuilder.DropCheckConstraint(
                name: "CK_machine_baseline_member_set_id_is_a_uuid",
                table: "machine_baseline_member");

            migrationBuilder.AddCheckConstraint(
                name: "CK_machine_baseline_set_approved_by_is_a_name",
                table: "machine_baseline_set",
                sql: "typeof(approved_by) = 'text' AND length(CAST(approved_by AS BLOB)) BETWEEN 1 AND 512 AND instr(CAST(approved_by AS BLOB), x'00') = 0 AND length(approved_by) BETWEEN 1 AND 128");

            migrationBuilder.AddCheckConstraint(
                name: "CK_machine_baseline_set_approved_on_is_a_version",
                table: "machine_baseline_set",
                sql: "approved_on IS NULL OR (typeof(approved_on) = 'text' AND length(CAST(approved_on AS BLOB)) BETWEEN 1 AND 128 AND instr(CAST(approved_on AS BLOB), x'00') = 0 AND length(approved_on) BETWEEN 1 AND 32)");

            migrationBuilder.AddCheckConstraint(
                name: "CK_machine_baseline_set_id_is_a_uuid",
                table: "machine_baseline_set",
                sql: "typeof(id) = 'text' AND length(CAST(id AS BLOB)) = 36 AND id GLOB '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-7[0-9a-f][0-9a-f][0-9a-f]-[89ab][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'");

            migrationBuilder.AddCheckConstraint(
                name: "CK_machine_baseline_member_fingerprint_is_a_digest",
                table: "machine_baseline_member",
                sql: "typeof(fingerprint) = 'text' AND length(CAST(fingerprint AS BLOB)) = 64 AND length(fingerprint) = 64 AND fingerprint NOT GLOB '*[^0-9a-f]*'");

            migrationBuilder.AddCheckConstraint(
                name: "CK_machine_baseline_member_id_is_a_uuid",
                table: "machine_baseline_member",
                sql: "typeof(id) = 'text' AND length(CAST(id AS BLOB)) = 36 AND id GLOB '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-7[0-9a-f][0-9a-f][0-9a-f]-[89ab][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'");

            migrationBuilder.AddCheckConstraint(
                name: "CK_machine_baseline_member_identity_is_bounded",
                table: "machine_baseline_member",
                sql: "typeof(identity) = 'text' AND length(CAST(identity AS BLOB)) BETWEEN 1 AND 8192 AND instr(CAST(identity AS BLOB), x'00') = 0 AND length(identity) BETWEEN 1 AND 2048");

            migrationBuilder.AddCheckConstraint(
                name: "CK_machine_baseline_member_set_id_is_a_uuid",
                table: "machine_baseline_member",
                sql: "typeof(set_id) = 'text' AND length(CAST(set_id AS BLOB)) = 36 AND set_id GLOB '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-7[0-9a-f][0-9a-f][0-9a-f]-[89ab][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "CK_machine_baseline_set_approved_by_is_a_name",
                table: "machine_baseline_set");

            migrationBuilder.DropCheckConstraint(
                name: "CK_machine_baseline_set_approved_on_is_a_version",
                table: "machine_baseline_set");

            migrationBuilder.DropCheckConstraint(
                name: "CK_machine_baseline_set_id_is_a_uuid",
                table: "machine_baseline_set");

            migrationBuilder.DropCheckConstraint(
                name: "CK_machine_baseline_member_fingerprint_is_a_digest",
                table: "machine_baseline_member");

            migrationBuilder.DropCheckConstraint(
                name: "CK_machine_baseline_member_id_is_a_uuid",
                table: "machine_baseline_member");

            migrationBuilder.DropCheckConstraint(
                name: "CK_machine_baseline_member_identity_is_bounded",
                table: "machine_baseline_member");

            migrationBuilder.DropCheckConstraint(
                name: "CK_machine_baseline_member_set_id_is_a_uuid",
                table: "machine_baseline_member");

            migrationBuilder.AddCheckConstraint(
                name: "CK_machine_baseline_set_approved_by_is_a_name",
                table: "machine_baseline_set",
                sql: "typeof(approved_by) = 'text' AND length(approved_by) BETWEEN 1 AND 128");

            migrationBuilder.AddCheckConstraint(
                name: "CK_machine_baseline_set_approved_on_is_a_version",
                table: "machine_baseline_set",
                sql: "approved_on IS NULL OR (typeof(approved_on) = 'text' AND length(approved_on) BETWEEN 1 AND 32)");

            migrationBuilder.AddCheckConstraint(
                name: "CK_machine_baseline_set_id_is_a_uuid",
                table: "machine_baseline_set",
                sql: "typeof(id) = 'text' AND length(id) = 36");

            migrationBuilder.AddCheckConstraint(
                name: "CK_machine_baseline_member_fingerprint_is_a_digest",
                table: "machine_baseline_member",
                sql: "typeof(fingerprint) = 'text' AND length(fingerprint) = 64 AND fingerprint NOT GLOB '*[^0-9a-f]*'");

            migrationBuilder.AddCheckConstraint(
                name: "CK_machine_baseline_member_id_is_a_uuid",
                table: "machine_baseline_member",
                sql: "typeof(id) = 'text' AND length(id) = 36");

            migrationBuilder.AddCheckConstraint(
                name: "CK_machine_baseline_member_identity_is_bounded",
                table: "machine_baseline_member",
                sql: "typeof(identity) = 'text' AND length(identity) BETWEEN 1 AND 2048");

            migrationBuilder.AddCheckConstraint(
                name: "CK_machine_baseline_member_set_id_is_a_uuid",
                table: "machine_baseline_member",
                sql: "typeof(set_id) = 'text' AND length(set_id) = 36");
        }
    }
}
