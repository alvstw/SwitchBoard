using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace SwitchBoard.Machine.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class CreateMachineBaseline : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "machine_baseline_set",
                columns: table => new
                {
                    id = table.Column<string>(type: "TEXT", nullable: false),
                    watched_set = table.Column<int>(type: "INTEGER", nullable: false),
                    approved_at = table.Column<long>(type: "INTEGER", nullable: false),
                    approved_by = table.Column<string>(type: "TEXT", nullable: false),
                    approved_on = table.Column<string>(type: "TEXT", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_machine_baseline_set", x => x.id);
                    table.CheckConstraint("CK_machine_baseline_set_approved_at_is_an_instant", "typeof(approved_at) = 'integer' AND approved_at BETWEEN -62135596800000 AND 253402300799999");
                    table.CheckConstraint("CK_machine_baseline_set_approved_by_is_a_name", "typeof(approved_by) = 'text' AND length(approved_by) BETWEEN 1 AND 128");
                    table.CheckConstraint("CK_machine_baseline_set_approved_on_is_a_version", "approved_on IS NULL OR (typeof(approved_on) = 'text' AND length(approved_on) BETWEEN 1 AND 32)");
                    table.CheckConstraint("CK_machine_baseline_set_id_is_a_uuid", "typeof(id) = 'text' AND length(id) = 36");
                    table.CheckConstraint("CK_machine_baseline_set_watched_set_is_a_number", "typeof(watched_set) = 'integer' AND watched_set BETWEEN -2147483648 AND 2147483647");
                });

            migrationBuilder.CreateTable(
                name: "machine_baseline_member",
                columns: table => new
                {
                    id = table.Column<string>(type: "TEXT", nullable: false),
                    set_id = table.Column<string>(type: "TEXT", nullable: false),
                    identity = table.Column<string>(type: "TEXT", nullable: false),
                    fingerprint = table.Column<string>(type: "TEXT", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_machine_baseline_member", x => x.id);
                    table.CheckConstraint("CK_machine_baseline_member_fingerprint_is_a_digest", "typeof(fingerprint) = 'text' AND length(fingerprint) = 64 AND fingerprint NOT GLOB '*[^0-9a-f]*'");
                    table.CheckConstraint("CK_machine_baseline_member_id_is_a_uuid", "typeof(id) = 'text' AND length(id) = 36");
                    table.CheckConstraint("CK_machine_baseline_member_identity_is_bounded", "typeof(identity) = 'text' AND length(identity) BETWEEN 1 AND 2048");
                    table.CheckConstraint("CK_machine_baseline_member_set_id_is_a_uuid", "typeof(set_id) = 'text' AND length(set_id) = 36");
                    table.ForeignKey(
                        name: "FK_machine_baseline_member_machine_baseline_set_set_id",
                        column: x => x.set_id,
                        principalTable: "machine_baseline_set",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_machine_baseline_member_set_id_identity",
                table: "machine_baseline_member",
                columns: new[] { "set_id", "identity" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_machine_baseline_set_watched_set",
                table: "machine_baseline_set",
                column: "watched_set",
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "machine_baseline_member");

            migrationBuilder.DropTable(
                name: "machine_baseline_set");
        }
    }
}
