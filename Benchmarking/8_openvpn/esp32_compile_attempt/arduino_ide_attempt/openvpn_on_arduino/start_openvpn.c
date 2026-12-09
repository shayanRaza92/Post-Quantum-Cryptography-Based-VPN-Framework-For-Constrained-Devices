/* C, not C++: OpenVPN's entry point is a plain main() (openvpn.c), which C++ code
 * may not call. arduino-esp32 itself starts from app_main(), so there is no clash. */
int main(int argc, char *argv[]);

int start_openvpn(void)
{
    char *argv[] = {"openvpn", "--config", "/spiffs/client.conf", 0};
    return main(3, argv);
}
