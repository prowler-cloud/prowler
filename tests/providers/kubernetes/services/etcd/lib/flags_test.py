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
