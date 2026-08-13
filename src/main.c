#include "cli.h"
#include "utils.h"

int main(int argc, char **argv)
{
    log_set_level(LOG_INFO);
    int rc = cli_run(argc, argv);
    return rc;
}
