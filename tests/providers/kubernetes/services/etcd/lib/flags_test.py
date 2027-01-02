from prowler.providers.kubernetes.services.etcd.lib.flags import is_flag_enabled


class TestIsFlagEnabled:
    def test_no_command(self):
        assert not is_flag_enabled(None, "--auto-tls")
        assert not is_flag_enabled([], "--auto-tls")

    def test_true_values(self):
        for value in ("true", "True", "TRUE", "t", "T", "1"):
            assert is_flag_enabled(["etcd", f"--auto-tls={value}"], "--auto-tls")

    def test_false_values(self):
        for value in ("false", "False", "FALSE", "f", "F", "0"):
            assert not is_flag_enabled(["etcd", f"--auto-tls={value}"], "--auto-tls")

    def test_last_occurrence_wins(self):
        assert not is_flag_enabled(
            ["etcd", "--auto-tls", "--auto-tls=false"], "--auto-tls"
        )
        assert is_flag_enabled(["etcd", "--auto-tls=false", "--auto-tls"], "--auto-tls")

    def test_other_flag_with_same_suffix(self):
        assert not is_flag_enabled(["etcd", "--peer-auto-tls=true"], "--auto-tls")

    def test_shell_string(self):
        for value, expected in (("true", True), ("false", False), ('"true"', True)):
            command = [
                "/bin/sh",
                "-c",
                f"exec etcd --name=main --auto-tls={value} --data-dir=/var/etcd 2>&1",
            ]
            assert is_flag_enabled(command, "--auto-tls") is expected
            assert not is_flag_enabled(command, "--peer-auto-tls")

    def test_shell_string_with_bare_flag(self):
        command = ["/bin/sh", "-c", "exec etcd --auto-tls; echo stopped"]
        assert is_flag_enabled(command, "--auto-tls")

    def test_shell_string_with_unbalanced_quote(self):
        command = ["/bin/sh", "-c", "echo it's etcd; exec etcd --auto-tls=true"]
        assert is_flag_enabled(command, "--auto-tls")
