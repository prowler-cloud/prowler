from functools import partial

from prowler.providers.common.provider import Provider
from prowler.providers.llm.llm_provider import LlmProvider


class TestLlmProviderConfig:
    def test_config_file_is_read_as_utf8(self, tmp_path, monkeypatch):
        # open() defaults to the locale encoding, cp1252 on Windows, which has no
        # character for 0x9D, the last byte of "”" in UTF-8. Mimic that default so
        # the test also fails on a POSIX runner when the file is not read as UTF-8.
        monkeypatch.setattr(
            "prowler.providers.llm.llm_provider.open",
            partial(open, encoding="cp1252"),
            raising=False,
        )
        # LlmProvider registers itself as the global provider
        monkeypatch.setattr(Provider, "_global", None)
        config_path = tmp_path / "promptfoo.yaml"
        config_path.write_text(
            "description: Prueba de “red team”\n"
            "targets:\n"
            "  - id: openai:gpt-4o-mini\n"
            "redteam:\n"
            "  purpose: Asistente de atención al cliente\n"
            "  plugins:\n"
            "    - id: harmful:hate\n"
            "    - id: pii\n",
            encoding="utf-8",
        )

        provider = LlmProvider(config_path=str(config_path))

        assert provider.model == "openai:gpt-4o-mini"
        assert provider.plugins == ["harmful:hate", "pii"]
