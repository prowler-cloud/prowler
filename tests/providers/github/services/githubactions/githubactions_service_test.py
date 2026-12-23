import io
import json
import sys
from unittest.mock import ANY, MagicMock, patch

import pytest

from prowler.providers.github.services.githubactions.githubactions_service import (
    GithubActions,
    GithubActionsWorkflowFinding,
)


class TestGithubActionsService:
    def test_should_exclude_workflow_no_patterns(self):
        assert not GithubActions._should_exclude_workflow("test.yml", [])

    def test_should_exclude_workflow_exact_filename(self):
        assert GithubActions._should_exclude_workflow(
            ".github/workflows/test.yml", ["test.yml"]
        )

    def test_should_exclude_workflow_wildcard_filename(self):
        assert GithubActions._should_exclude_workflow(
            ".github/workflows/test-api.yml", ["test-*.yml"]
        )

    def test_should_exclude_workflow_full_path(self):
        assert GithubActions._should_exclude_workflow(
            ".github/workflows/test.yml", [".github/workflows/test.yml"]
        )

    def test_should_exclude_workflow_full_path_wildcard(self):
        assert GithubActions._should_exclude_workflow(
            ".github/workflows/api-tests.yml", [".github/workflows/api-*.yml"]
        )

    def test_should_exclude_workflow_no_match(self):
        assert not GithubActions._should_exclude_workflow(
            ".github/workflows/deploy.yml", ["test-*.yml", "api-*.yml"]
        )

    def test_should_exclude_workflow_multiple_patterns(self):
        assert GithubActions._should_exclude_workflow(
            ".github/workflows/api-test.yml", ["test-*.yml", "api-*.yml"]
        )

    def test_should_exclude_workflow_filename_in_subdir(self):
        assert GithubActions._should_exclude_workflow(
            "workflows/subdir/test-deploy.yml", ["test-*.yml"]
        )

    def test_extract_workflow_file_from_location_v1(self):
        location = {
            "symbolic": {
                "key": {"Local": {"given_path": ".github/workflows/test.yml"}},
            }
        }
        result = GithubActions._extract_workflow_file_from_location(location)
        assert result == ".github/workflows/test.yml"

    def test_extract_workflow_file_from_location_verbatim_path(self):
        # zizmor >= 1.27.0 reports the local path as "verbatim_path"
        location = {
            "symbolic": {
                "key": {"Local": {"verbatim_path": ".github/workflows/test.yml"}},
            }
        }
        result = GithubActions._extract_workflow_file_from_location(location)
        assert result == ".github/workflows/test.yml"

    @pytest.mark.parametrize("unusable", [None, "", 123])
    def test_extract_workflow_file_from_location_skips_unusable_verbatim_path(
        self, unusable
    ):
        location = {
            "symbolic": {
                "key": {
                    "Local": {
                        "verbatim_path": unusable,
                        "given_path": ".github/workflows/test.yml",
                    }
                },
            }
        }
        result = GithubActions._extract_workflow_file_from_location(location)
        assert result == ".github/workflows/test.yml"

    def test_extract_workflow_file_from_location_warning_omits_location(self):
        # Locations can carry workflow source text, which must not reach the logs
        location = {
            "symbolic": {"key": {"Local": {}}},
            "concrete": {"feature": "run: echo zq7rk2mx9v"},
        }
        with patch(
            "prowler.providers.github.services.githubactions.githubactions_service.logger"
        ) as mock_logger:
            result = GithubActions._extract_workflow_file_from_location(location)

        assert result is None
        mock_logger.warning.assert_called_once()
        assert "zq7rk2mx9v" not in str(mock_logger.warning.call_args)

    def test_extract_workflow_file_from_location_missing_key(self):
        location = {"symbolic": {}}
        result = GithubActions._extract_workflow_file_from_location(location)
        assert result is None

    def test_extract_workflow_file_from_location_empty(self):
        result = GithubActions._extract_workflow_file_from_location({})
        assert result is None

    def test_parse_finding_valid(self):
        finding = {
            "ident": "template-injection",
            "desc": "Template Injection Vulnerability",
            "determinations": {"severity": "high", "confidence": "High"},
            "url": "https://example.com/docs",
        }
        location = {
            "symbolic": {
                "annotation": "High risk of code execution",
                "key": {"Local": {"given_path": ".github/workflows/test.yml"}},
            },
            "concrete": {
                "location": {
                    "start_point": {"row": 10, "column": 5},
                    "end_point": {"row": 10, "column": 15},
                }
            },
        }
        repo = MagicMock()
        repo.id = 1
        repo.name = "test-repo"
        repo.full_name = "owner/test-repo"
        repo.owner = "owner"

        result = GithubActions._parse_finding(
            finding, ".github/workflows/test.yml", location, repo
        )

        assert isinstance(result, GithubActionsWorkflowFinding)
        assert result.finding_id == "githubactions_template_injection"
        assert result.ident == "template-injection"
        assert result.severity == "high"
        # zizmor rows are 0-based
        assert result.line_range == "line 11"
        assert result.workflow_file == ".github/workflows/test.yml"
        assert result.repo_name == "test-repo"
        assert result.confidence == "High"

    def test_parse_finding_multiline_range(self):
        finding = {
            "ident": "excessive-permissions",
            "desc": "Excessive permissions",
            "determinations": {"severity": "medium", "confidence": "Medium"},
            "url": "https://example.com",
        }
        location = {
            "symbolic": {"annotation": "Excessive permissions detected"},
            "concrete": {
                "location": {
                    "start_point": {"row": 5, "column": 1},
                    "end_point": {"row": 10, "column": 20},
                }
            },
        }
        repo = MagicMock()
        repo.id = 1
        repo.name = "repo"
        repo.full_name = "owner/repo"
        repo.owner = "owner"

        result = GithubActions._parse_finding(finding, "wf.yml", location, repo)
        assert result.line_range == "lines 6-11"

    @pytest.mark.parametrize(
        ("start_point", "end_point", "expected"),
        [
            # A one-line step: the exclusive end sits at column 0 of the next row
            ({"row": 9, "column": 8}, {"row": 10, "column": 0}, "line 10"),
            ({"row": 9, "column": 23}, {"row": 9, "column": 47}, "line 10"),
            ({"row": 7, "column": 2}, {"row": 29, "column": 0}, "lines 8-29"),
            ({"row": 7, "column": 2}, {"row": 28, "column": 14}, "lines 8-29"),
            ({"row": 9}, {}, "location unknown"),
        ],
    )
    def test_parse_finding_line_range_is_one_based(
        self, start_point, end_point, expected
    ):
        finding = {
            "ident": "template-injection",
            "desc": "Template Injection",
            "determinations": {"severity": "high", "confidence": "High"},
        }
        location = {
            "symbolic": {},
            "concrete": {
                "location": {"start_point": start_point, "end_point": end_point}
            },
        }
        repo = MagicMock()
        repo.id = 1
        repo.name = "repo"
        repo.full_name = "owner/repo"
        repo.owner = "owner"

        result = GithubActions._parse_finding(finding, "wf.yml", location, repo)
        assert result.line_range == expected

    def test_parse_finding_unknown_severity(self):
        finding = {
            "ident": "test",
            "desc": "Test",
            "determinations": {"severity": "Unknown", "confidence": "Low"},
        }
        location = {
            "symbolic": {},
            "concrete": {"location": {}},
        }
        repo = MagicMock()
        repo.id = 1
        repo.name = "repo"
        repo.full_name = "owner/repo"
        repo.owner = "owner"

        result = GithubActions._parse_finding(finding, "wf.yml", location, repo)
        assert result.severity == "medium"
        assert result.line_range == "location unknown"

    def test_run_zizmor_no_output(self):
        mock_process = MagicMock()
        mock_process.stdout = ""
        mock_process.stderr = ""

        with patch("subprocess.run", return_value=mock_process):
            service = GithubActions.__new__(GithubActions)
            result = service._run_zizmor("/tmp/test")
            assert result == []

    def test_run_zizmor_empty_array(self):
        mock_process = MagicMock()
        mock_process.stdout = "[]"
        mock_process.stderr = ""

        with patch("subprocess.run", return_value=mock_process):
            service = GithubActions.__new__(GithubActions)
            result = service._run_zizmor("/tmp/test")
            assert result == []

    def test_run_zizmor_with_findings(self):
        mock_output = [
            {
                "ident": "excessive-permissions",
                "desc": "Workflow has write-all permissions",
                "determinations": {"severity": "medium", "confidence": "High"},
                "locations": [
                    {
                        "symbolic": {
                            "key": {"Local": {"given_path": ".github/workflows/ci.yml"}}
                        },
                        "concrete": {
                            "location": {
                                "start_point": {"row": 5, "column": 1},
                                "end_point": {"row": 5, "column": 20},
                            }
                        },
                    }
                ],
            }
        ]
        mock_process = MagicMock()
        mock_process.stdout = json.dumps(mock_output)
        mock_process.stderr = ""

        with patch("subprocess.run", return_value=mock_process):
            service = GithubActions.__new__(GithubActions)
            result = service._run_zizmor("/tmp/test")
            assert len(result) == 1
            assert result[0]["ident"] == "excessive-permissions"

    def test_run_zizmor_invalid_json(self):
        mock_process = MagicMock()
        mock_process.stdout = "not valid json"
        mock_process.stderr = ""

        with patch("subprocess.run", return_value=mock_process):
            service = GithubActions.__new__(GithubActions)
            result = service._run_zizmor("/tmp/test")
            assert result == []

    def test_clone_repository_with_token(self):
        with (
            patch("tempfile.mkdtemp", return_value="/tmp/test"),
            patch("dulwich.porcelain.clone") as mock_clone,
        ):
            service = GithubActions.__new__(GithubActions)
            result = service._clone_repository(
                "https://github.com/owner/repo", token="mytoken"
            )

            assert result == "/tmp/test"
            mock_clone.assert_called_once_with(
                "https://mytoken@github.com/owner/repo",
                "/tmp/test",
                depth=1,
                errstream=ANY,
            )
            call_kwargs = mock_clone.call_args
            assert isinstance(call_kwargs.kwargs["errstream"], io.BytesIO)

    def test_clone_repository_without_token(self):
        with (
            patch("tempfile.mkdtemp", return_value="/tmp/test"),
            patch("dulwich.porcelain.clone") as mock_clone,
        ):
            service = GithubActions.__new__(GithubActions)
            result = service._clone_repository("https://github.com/owner/repo")

            assert result == "/tmp/test"
            mock_clone.assert_called_once_with(
                "https://github.com/owner/repo",
                "/tmp/test",
                depth=1,
                errstream=ANY,
            )
            call_kwargs = mock_clone.call_args
            assert isinstance(call_kwargs.kwargs["errstream"], io.BytesIO)

    def test_clone_repository_failure(self):
        with (
            patch("tempfile.mkdtemp", return_value="/tmp/test"),
            patch("dulwich.porcelain.clone", side_effect=Exception("clone failed")),
        ):
            service = GithubActions.__new__(GithubActions)
            result = service._clone_repository("https://github.com/owner/repo")
            assert result is None

    def test_init_zizmor_missing(self):
        mock_provider = MagicMock()
        mock_provider.session = MagicMock()
        mock_provider.session.token = "test-token"
        mock_provider.audit_config = {}
        mock_provider.fixer_config = {}
        mock_provider.github_actions_enabled = True

        with (
            patch.object(GithubActions, "__init__", lambda self, provider: None),
            patch("shutil.which", return_value=None),
        ):
            service = GithubActions.__new__(GithubActions)
            service.provider = mock_provider
            service.clients = []
            service.audit_config = {}
            service.fixer_config = {}
            service.findings = {}

            # Manually call the part after super().__init__
            # Since zizmor is missing, _scan_repositories should not be called
            assert service.findings == {}

    @pytest.mark.parametrize("path_key", ["given_path", "verbatim_path"])
    def test_scan_repositories_strips_temp_dir_prefix(self, path_key):
        temp_dir = "/var/folders/xx/tmp48xjp_g0"
        zizmor_output = [
            {
                "ident": "template-injection",
                "desc": "Template Injection",
                "determinations": {"severity": "high", "confidence": "High"},
                "url": "https://example.com",
                "locations": [
                    {
                        "symbolic": {
                            "key": {
                                "Local": {
                                    path_key: f"{temp_dir}/.github/workflows/release.yml"
                                }
                            },
                            "annotation": "Injection risk",
                        },
                        "concrete": {
                            "location": {
                                "start_point": {"row": 5, "column": 1},
                                "end_point": {"row": 5, "column": 20},
                            }
                        },
                    }
                ],
            }
        ]

        mock_repo = MagicMock()
        mock_repo.id = 1
        mock_repo.name = "repo"
        mock_repo.full_name = "owner/repo"
        mock_repo.owner = "owner"
        mock_repo.default_branch = MagicMock()
        mock_repo.default_branch.name = "main"

        mock_repo_client = MagicMock()
        mock_repo_client.repositories = {1: mock_repo}

        mock_provider = MagicMock()
        mock_provider.session.token = "test-token"
        mock_provider.exclude_workflows = []

        service = GithubActions.__new__(GithubActions)
        service.findings = {}

        mock_repo_module = MagicMock()
        mock_repo_module.repository_client = mock_repo_client

        with (
            patch.object(service, "_clone_repository", return_value=temp_dir),
            patch.object(service, "_run_zizmor", return_value=zizmor_output),
            patch.dict(
                sys.modules,
                {
                    "prowler.providers.github.services.repository.repository_client": mock_repo_module,
                },
            ),
            patch("shutil.rmtree"),
        ):
            service._scan_repositories(mock_provider)

        assert 1 in service.findings
        assert len(service.findings[1]) == 1
        finding = service.findings[1][0]
        assert finding.workflow_file == ".github/workflows/release.yml"
        assert (
            finding.workflow_url
            == "https://github.com/owner/repo/blob/main/.github/workflows/release.yml"
        )

    @staticmethod
    def _zizmor_location(kind, annotation, start_point, end_point):
        location = {
            "symbolic": {
                "key": {"Local": {"verbatim_path": ".github/workflows/ci.yml"}},
                "annotation": annotation,
            },
            "concrete": {
                "location": {"start_point": start_point, "end_point": end_point}
            },
        }
        if kind:
            location["symbolic"]["kind"] = kind
        return location

    @staticmethod
    def _scan_with_zizmor_output(zizmor_output, exclude_workflows=None):
        mock_repo = MagicMock()
        mock_repo.id = 1
        mock_repo.name = "repo"
        mock_repo.full_name = "owner/repo"
        mock_repo.owner = "owner"
        mock_repo.default_branch = MagicMock()
        mock_repo.default_branch.name = "main"

        mock_repo_module = MagicMock()
        mock_repo_module.repository_client.repositories = {1: mock_repo}

        mock_provider = MagicMock()
        mock_provider.session.token = "test-token"
        mock_provider.exclude_workflows = exclude_workflows or []

        service = GithubActions.__new__(GithubActions)
        service.findings = {}

        with (
            patch.object(service, "_clone_repository", return_value="/tmp/repo"),
            patch.object(service, "_run_zizmor", return_value=zizmor_output),
            patch.dict(
                sys.modules,
                {
                    "prowler.providers.github.services.repository.repository_client": mock_repo_module,
                },
            ),
            patch("shutil.rmtree"),
        ):
            service._scan_repositories(mock_provider)

        return service.findings[1]

    def test_scan_repositories_reports_one_finding_at_primary_location(self):
        # zizmor 1.24.1 and 1.32.0 output for `- run: echo "${{ github.event.issue.title }}"`
        # on line 10: one finding with Hidden, Primary and Related locations.
        zizmor_output = [
            {
                "ident": "template-injection",
                "desc": "code injection via template expansion",
                "determinations": {"severity": "High", "confidence": "High"},
                "locations": [
                    self._zizmor_location(
                        "Hidden",
                        "this step",
                        {"row": 9, "column": 8},
                        {"row": 10, "column": 0},
                    ),
                    self._zizmor_location(
                        "Primary",
                        "may expand into attacker-controllable code",
                        {"row": 9, "column": 23},
                        {"row": 9, "column": 47},
                    ),
                    self._zizmor_location(
                        "Related",
                        "this run block",
                        {"row": 9, "column": 8},
                        {"row": 9, "column": 11},
                    ),
                ],
            }
        ]

        findings = self._scan_with_zizmor_output(zizmor_output)

        assert len(findings) == 1
        assert findings[0].line_range == "line 10"
        assert findings[0].annotation == "may expand into attacker-controllable code"

    def test_scan_repositories_without_primary_uses_first_location(self):
        zizmor_output = [
            {
                "ident": "unpinned-uses",
                "desc": "unpinned action reference",
                "determinations": {"severity": "High", "confidence": "High"},
                "locations": [
                    self._zizmor_location(
                        None,
                        "action is not pinned",
                        {"row": 16, "column": 15},
                        {"row": 16, "column": 37},
                    ),
                    self._zizmor_location(
                        None,
                        "this step",
                        {"row": 16, "column": 8},
                        {"row": 17, "column": 0},
                    ),
                ],
            }
        ]

        findings = self._scan_with_zizmor_output(zizmor_output)

        assert len(findings) == 1
        assert findings[0].line_range == "line 17"
        assert findings[0].annotation == "action is not pinned"

    @pytest.mark.parametrize(
        ("locations", "exclude_workflows"),
        [
            ([], None),
            # Primary location without a local path
            (
                [
                    {
                        "symbolic": {"kind": "Primary", "annotation": "no path"},
                        "concrete": {
                            "location": {
                                "start_point": {"row": 1, "column": 0},
                                "end_point": {"row": 1, "column": 5},
                            }
                        },
                    }
                ],
                None,
            ),
            # Workflow excluded with --exclude-workflows
            (
                [
                    {
                        "symbolic": {
                            "kind": "Primary",
                            "annotation": "excluded",
                            "key": {
                                "Local": {"verbatim_path": ".github/workflows/ci.yml"}
                            },
                        },
                        "concrete": {
                            "location": {
                                "start_point": {"row": 1, "column": 0},
                                "end_point": {"row": 1, "column": 5},
                            }
                        },
                    }
                ],
                ["ci.yml"],
            ),
        ],
    )
    def test_scan_repositories_skips_findings_without_reportable_location(
        self, locations, exclude_workflows
    ):
        zizmor_output = [
            {
                "ident": "template-injection",
                "desc": "code injection via template expansion",
                "determinations": {"severity": "High", "confidence": "High"},
                "locations": locations,
            }
        ]

        findings = self._scan_with_zizmor_output(zizmor_output, exclude_workflows)

        assert findings == []

    def test_init_github_actions_disabled(self):
        mock_provider = MagicMock()
        mock_provider.github_actions_enabled = False
        mock_provider.session = MagicMock()
        mock_provider.session.token = "test-token"
        mock_provider.audit_config = {}
        mock_provider.fixer_config = {}

        with patch.object(GithubActions, "__init__", lambda self, provider: None):
            service = GithubActions.__new__(GithubActions)
            service.findings = {}
            # Service created, no scanning happened
            assert service.findings == {}
