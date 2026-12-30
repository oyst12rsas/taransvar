/* Runs the real taralink functions against a disposable database:
 *   udp <senderIp> <message>    a threat message from a partner
 *   tag <ipHex> <portHex> <tagHex>   an observed tag in a traffic report
 *   change <unitIp> <severity>  tell partners on open connections */
#define main taralink_main
#include "../taralink/taralink.c"
#undef main

int main(int argc, char **argv)
{
    if (argc == 4 && !strcmp(argv[1], "udp"))
        registerRemoteInfection(ntohl(inet_addr(argv[2])), argv[3]);
    else if (argc == 5 && !strcmp(argv[1], "tag")) {
        MYSQL *conn = getConnection();
        checkUpdateHackReport(conn, argv[2], argv[3], argv[4]);
        mysql_close(conn);
    } else if (argc == 4 && !strcmp(argv[1], "change"))
        init_background_infecton_change_partner_notification(ntohl(inet_addr(argv[2])), 0xFFFFFFFF, "1", 0, 9, atoi(argv[3]), 0, "Bot unit=5");
    else
        return 2;
    return 0;
}
