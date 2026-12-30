`apiserver_auth_mode_not_always_allow` no longer reports `FAIL` on clusters that use `--authorization-config`, such as Talos Linux; it gives no finding, since the referenced file is not inspected
