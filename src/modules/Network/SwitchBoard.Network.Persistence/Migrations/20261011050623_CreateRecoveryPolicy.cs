using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace SwitchBoard.Network.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class CreateRecoveryPolicy : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "network_recovery_policy",
                columns: table => new
                {
                    id = table.Column<int>(type: "INTEGER", nullable: false),
                    mode = table.Column<int>(type: "INTEGER", nullable: false),
                    changed_at = table.Column<long>(type: "INTEGER", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_network_recovery_policy", x => x.id);
                    table.CheckConstraint("CK_network_recovery_policy_changed_at_is_an_instant", "changed_at IS NULL OR (typeof(changed_at) = 'integer' AND changed_at BETWEEN -62135596800000 AND 253402300799999)");
                    table.CheckConstraint("CK_network_recovery_policy_mode_is_a_number", "typeof(mode) = 'integer' AND mode BETWEEN -2147483648 AND 2147483647");
                    table.CheckConstraint("CK_network_recovery_policy_only_one", "id = 1");
                });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "network_recovery_policy");
        }
    }
}
