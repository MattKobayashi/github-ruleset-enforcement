import base64
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import yaml

from main import (
    DEFAULT_TEMPLATE_SOURCE,
    GitHubAPIError,
    GitHubRulesetEnforcer,
    GitHubWorkflowLoader,
    Repository,
    branch_matches,
    ensure_required_status_rule,
    ensure_ruleset_enforcement,
    format_ruleset_diff,
    get_template_for_repository,
    load_all_templates,
    parse_args,
    rulesets_are_equal,
    workflow_targets_branch,
)


class ReusableWorkflowResolutionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.enforcer = GitHubRulesetEnforcer("repo-owner", "org", "token")

    def test_cross_owner_reusable_workflow_context(self) -> None:
        root_workflow = {
            "name": "CI",
            "jobs": {
                "image": {
                    "name": "Image",
                    "uses": "external-owner/actions-workflows/.github/workflows/test.yaml@main",
                }
            },
        }
        reusable_workflow = {
            "name": "Test",
            "on": {"workflow_call": {}},
            "jobs": {"image": {"name": "Image", "runs-on": "ubuntu-latest"}},
        }

        self.enforcer.fetch_workflow_definition = lambda owner, repo, path, ref: (  # type: ignore[method-assign]
            reusable_workflow
            if (owner, repo, path, ref)
            == (
                "external-owner",
                "actions-workflows",
                ".github/workflows/test.yaml",
                "main",
            )
            else None
        )

        checks = self.enforcer.extract_job_names_for_workflow(
            "repo-owner", "app", root_workflow
        )

        self.assertEqual(checks, {"CI / Image / Image"})

    def test_repository_defined_workflow_uses_job_name_only(self) -> None:
        workflow = {
            "name": "CI",
            "jobs": {
                "lint": {"name": "Lint", "runs-on": "ubuntu-latest"},
                "test": {"runs-on": "ubuntu-latest"},
            },
        }

        checks = self.enforcer.extract_job_names_for_workflow(
            "repo-owner", "app", workflow, include_workflow_name=False
        )

        self.assertEqual(checks, {"Lint", "test"})

    def test_local_reusable_workflow_context_uses_default_branch(self) -> None:
        root_workflow = {
            "name": "CI",
            "jobs": {
                "image": {"name": "Image", "uses": "./.github/workflows/test.yaml"}
            },
        }
        reusable_workflow = {
            "name": "Test",
            "on": {"workflow_call": {}},
            "jobs": {"image": {"name": "Image", "runs-on": "ubuntu-latest"}},
        }

        self.enforcer._default_branch_for_repository = lambda repository: "trunk"  # type: ignore[method-assign]
        self.enforcer.fetch_workflow_definition = lambda owner, repo, path, ref: (  # type: ignore[method-assign]
            reusable_workflow
            if (owner, repo, path, ref)
            == ("repo-owner", "app", ".github/workflows/test.yaml", "trunk")
            else None
        )

        checks = self.enforcer.extract_job_names_for_workflow(
            "repo-owner", "app", root_workflow
        )

        self.assertEqual(checks, {"CI / Image / Image"})

    def test_local_reusable_workflow_uses_caller_ref_when_provided(self) -> None:
        root_workflow = {
            "name": "CI",
            "jobs": {
                "image": {"name": "Image", "uses": "./.github/workflows/test.yaml"}
            },
        }
        reusable_workflow = {
            "name": "Test",
            "on": {"workflow_call": {}},
            "jobs": {"image": {"name": "Image", "runs-on": "ubuntu-latest"}},
        }

        self.enforcer._default_branch_for_repository = lambda repository: "trunk"  # type: ignore[method-assign]
        self.enforcer.fetch_workflow_definition = lambda owner, repo, path, ref: (  # type: ignore[method-assign]
            reusable_workflow
            if (owner, repo, path, ref)
            == ("repo-owner", "app", ".github/workflows/test.yaml", "feature/refactor")
            else None
        )

        checks = self.enforcer.extract_job_names_for_workflow(
            "repo-owner", "app", root_workflow, workflow_ref="feature/refactor"
        )

        self.assertEqual(checks, {"CI / Image / Image"})

    def test_nested_reusable_workflow_contexts_are_resolved_transitively(self) -> None:
        root_workflow = {
            "name": "CI",
            "jobs": {
                "image": {
                    "name": "Image",
                    "uses": "external-owner/actions-workflows/.github/workflows/test.yaml@main",
                }
            },
        }
        reusable_workflow = {
            "name": "Test",
            "on": {"workflow_call": {}},
            "jobs": {
                "image": {
                    "uses": "external-owner/actions-workflows/.github/workflows/image.yaml@main"
                }
            },
        }
        nested_workflow = {
            "name": "Image",
            "on": {"workflow_call": {}},
            "jobs": {"build": {"name": "Build", "runs-on": "ubuntu-latest"}},
        }

        definitions = {
            (
                "external-owner",
                "actions-workflows",
                ".github/workflows/test.yaml",
                "main",
            ): reusable_workflow,
            (
                "external-owner",
                "actions-workflows",
                ".github/workflows/image.yaml",
                "main",
            ): nested_workflow,
        }
        self.enforcer.fetch_workflow_definition = lambda owner, repo, path, ref: (
            definitions.get(  # type: ignore[method-assign]
                (owner, repo, path, ref)
            )
        )

        checks = self.enforcer.extract_job_names_for_workflow(
            "repo-owner", "app", root_workflow
        )

        self.assertEqual(checks, {"CI / Image / image / Build"})

    def test_reusable_workflow_cycles_do_not_recurse_forever(self) -> None:
        root_workflow = {
            "name": "CI",
            "jobs": {
                "image": {
                    "name": "Image",
                    "uses": "external-owner/actions-workflows/.github/workflows/test.yaml@main",
                }
            },
        }
        reusable_workflow = {
            "name": "Test",
            "on": {"workflow_call": {}},
            "jobs": {
                "again": {
                    "uses": "external-owner/actions-workflows/.github/workflows/test.yaml@main"
                },
                "image": {"name": "Image", "runs-on": "ubuntu-latest"},
            },
        }

        self.enforcer.fetch_workflow_definition = lambda owner, repo, path, ref: (  # type: ignore[method-assign]
            reusable_workflow
            if (owner, repo, path, ref)
            == (
                "external-owner",
                "actions-workflows",
                ".github/workflows/test.yaml",
                "main",
            )
            else None
        )

        checks = self.enforcer.extract_job_names_for_workflow(
            "repo-owner", "app", root_workflow
        )

        self.assertEqual(checks, {"CI / Image / Image"})

    def test_excluded_checks_apply_within_reusable_workflows(self) -> None:
        enforcer = GitHubRulesetEnforcer(
            "repo-owner", "org", "token", excluded_required_checks=["Image"]
        )
        root_workflow = {
            "name": "CI",
            "jobs": {
                "image": {
                    "name": "Image",
                    "uses": "external-owner/actions-workflows/.github/workflows/test.yaml@main",
                }
            },
        }
        reusable_workflow = {
            "name": "Test",
            "on": {"workflow_call": {}},
            "jobs": {
                "image": {"name": "Image", "runs-on": "ubuntu-latest"},
                "lint": {"name": "Image", "runs-on": "ubuntu-latest"},
            },
        }

        enforcer.fetch_workflow_definition = lambda owner, repo, path, ref: (  # type: ignore[method-assign]
            reusable_workflow
            if (owner, repo, path, ref)
            == (
                "external-owner",
                "actions-workflows",
                ".github/workflows/test.yaml",
                "main",
            )
            else None
        )

        checks = enforcer.extract_job_names_for_workflow(
            "repo-owner", "app", root_workflow
        )

        self.assertEqual(checks, set())

    def test_mixed_local_and_remote_nested_reusable_workflows(self) -> None:
        root_workflow = {
            "name": "CI",
            "jobs": {"local": {"uses": "./.github/workflows/local.yaml"}},
        }
        local_workflow = {
            "name": "Local",
            "on": {"workflow_call": {}},
            "jobs": {
                "remote": {
                    "uses": "external-owner/actions-workflows/.github/workflows/test.yaml@v1"
                }
            },
        }
        remote_workflow = {
            "name": "Test",
            "on": {"workflow_call": {}},
            "jobs": {"image": {"name": "Image", "runs-on": "ubuntu-latest"}},
        }

        definitions = {
            (
                "repo-owner",
                "app",
                ".github/workflows/local.yaml",
                "feature/refactor",
            ): local_workflow,
            (
                "external-owner",
                "actions-workflows",
                ".github/workflows/test.yaml",
                "v1",
            ): remote_workflow,
        }
        self.enforcer.fetch_workflow_definition = lambda owner, repo, path, ref: (  # type: ignore[method-assign]
            definitions.get((owner, repo, path, ref))
        )
        self.enforcer._default_branch_for_repository = lambda repository: "main"  # type: ignore[method-assign]

        checks = self.enforcer.extract_job_names_for_workflow(
            "repo-owner", "app", root_workflow, workflow_ref="feature/refactor"
        )

        self.assertEqual(checks, {"CI / local / remote / Image"})

    def test_sibling_calls_to_same_reusable_workflow_are_not_skipped(self) -> None:
        root_workflow = {
            "name": "CI",
            "jobs": {
                "linux": {"name": "Linux", "uses": "./.github/workflows/build.yaml"},
                "macos": {"name": "macOS", "uses": "./.github/workflows/build.yaml"},
            },
        }
        reusable_workflow = {
            "name": "Build",
            "on": {"workflow_call": {}},
            "jobs": {"test": {"name": "Test", "runs-on": "ubuntu-latest"}},
        }

        self.enforcer.fetch_workflow_definition = lambda owner, repo, path, ref: (  # type: ignore[method-assign]
            reusable_workflow
            if (owner, repo, path, ref)
            == ("repo-owner", "app", ".github/workflows/build.yaml", "main")
            else None
        )

        checks = self.enforcer.extract_job_names_for_workflow(
            "repo-owner", "app", root_workflow, workflow_ref="main"
        )

        self.assertEqual(checks, {"CI / Linux / Test", "CI / macOS / Test"})

    def test_distinct_reusable_workflows_with_same_name_do_not_collide(self) -> None:
        root_workflow = {
            "name": "Shared",
            "jobs": {
                "next": {"name": "Step", "uses": "./.github/workflows/next.yaml"},
            },
        }
        next_workflow = {
            "name": "Shared",
            "on": {"workflow_call": {}},
            "jobs": {"lint": {"name": "Lint", "runs-on": "ubuntu-latest"}},
        }

        self.enforcer.fetch_workflow_definition = lambda owner, repo, path, ref: (  # type: ignore[method-assign]
            next_workflow
            if (owner, repo, path, ref)
            == ("repo-owner", "app", ".github/workflows/next.yaml", "main")
            else None
        )

        checks = self.enforcer.extract_job_names_for_workflow(
            "repo-owner",
            "app",
            root_workflow,
            workflow_ref="main",
            workflow_path=".github/workflows/root.yaml",
        )

        self.assertEqual(checks, {"Shared / Step / Lint"})

    def test_excluded_checks_can_match_full_context(self) -> None:
        enforcer = GitHubRulesetEnforcer(
            "repo-owner",
            "org",
            "token",
            excluded_required_checks=["CI / Image / Image"],
        )
        root_workflow = {
            "name": "CI",
            "jobs": {
                "image": {
                    "name": "Image",
                    "uses": "external-owner/actions-workflows/.github/workflows/test.yaml@main",
                }
            },
        }
        reusable_workflow = {
            "name": "Test",
            "on": {"workflow_call": {}},
            "jobs": {
                "image": {"name": "Image", "runs-on": "ubuntu-latest"},
                "lint": {"name": "Lint", "runs-on": "ubuntu-latest"},
            },
        }
        enforcer.fetch_workflow_definition = lambda owner, repo, path, ref: (  # type: ignore[method-assign]
            reusable_workflow
            if (owner, repo, path, ref)
            == (
                "external-owner",
                "actions-workflows",
                ".github/workflows/test.yaml",
                "main",
            )
            else None
        )

        checks = enforcer.extract_job_names_for_workflow(
            "repo-owner", "app", root_workflow
        )

        self.assertEqual(checks, {"CI / Image / Lint"})


class WorkflowMatchingTests(unittest.TestCase):
    def test_github_workflow_loader_keeps_on_key_as_string(self) -> None:
        raw = """
        name: CI
        on:
          pull_request:
            branches: [main]
        jobs:
          test:
            runs-on: ubuntu-latest
        """
        loaded = yaml.load(raw, Loader=GitHubWorkflowLoader)
        self.assertIn("on", loaded)
        self.assertNotIn(True, loaded)

    def test_workflow_targets_branch_variants(self) -> None:
        self.assertTrue(workflow_targets_branch({"on": "pull_request"}, "main"))
        self.assertTrue(
            workflow_targets_branch({"on": ["push", "pull_request_target"]}, "main")
        )
        self.assertFalse(workflow_targets_branch({"on": ["push"]}, "main"))
        self.assertTrue(
            workflow_targets_branch(
                {"on": {"pull_request": {"branches": ["*", "!dev"]}}}, "main"
            )
        )
        self.assertFalse(
            workflow_targets_branch(
                {"on": {"pull_request": {"branches": ["*", "!main"]}}}, "main"
            )
        )

    def test_branch_matches_ignore_with_negation(self) -> None:
        self.assertFalse(branch_matches({"branches-ignore": ["main"]}, "main"))
        self.assertTrue(branch_matches({"branches-ignore": ["*", "!main"]}, "main"))
        self.assertFalse(branch_matches({"branches-ignore": ["*", "!main"]}, "develop"))


class RulesetComparisonAndRuleTests(unittest.TestCase):
    def test_rulesets_are_equal_ignores_readonly_fields_and_list_order(self) -> None:
        existing = {
            "id": 42,
            "node_id": "abc",
            "created_at": "2026-01-01T00:00:00Z",
            "name": "Enforced Rules",
            "rules": [
                {"type": "non_fast_forward"},
                {"type": "deletion"},
            ],
        }
        proposed = {
            "name": "Enforced Rules",
            "rules": [
                {"type": "deletion"},
                {"type": "non_fast_forward"},
            ],
        }
        self.assertTrue(rulesets_are_equal(existing, proposed))
        self.assertEqual(format_ruleset_diff(existing, proposed), "")

    def test_ensure_required_status_rule_add_merge_and_remove(self) -> None:
        ruleset: dict = {"name": "Enforced Rules", "rules": [{"type": "deletion"}]}
        ensure_required_status_rule(ruleset, {"Lint", "Test"})
        status_rule = next(
            r for r in ruleset["rules"] if r["type"] == "required_status_checks"
        )
        self.assertEqual(
            status_rule["parameters"]["required_status_checks"],
            [{"context": "Lint"}, {"context": "Test"}],
        )

        ensure_required_status_rule(ruleset, set())
        self.assertEqual(ruleset["rules"], [{"type": "deletion"}])


class TemplateLoadingTests(unittest.TestCase):
    def test_load_all_templates_and_case_insensitive_lookup(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "default.json").write_text(
                json.dumps({"name": "Default", "source": DEFAULT_TEMPLATE_SOURCE}),
                encoding="utf-8",
            )
            (root / "server.json").write_text(
                json.dumps({"name": "Server", "source": "MattKobayashi/Server"}),
                encoding="utf-8",
            )
            (root / "invalid.json").write_text("{not-json", encoding="utf-8")

            default_tpl, repo_tpls = load_all_templates(tmpdir)
            self.assertEqual(default_tpl["name"], "Default")
            self.assertEqual(
                get_template_for_repository("server", repo_tpls, default_tpl)["name"],
                "Server",
            )
            self.assertEqual(
                get_template_for_repository("other", repo_tpls, default_tpl)["name"],
                "Default",
            )


class CLITests(unittest.TestCase):
    def test_parse_args_uses_github_token_env_var(self) -> None:
        with patch.dict(os.environ, {"GITHUB_TOKEN": "env-token"}, clear=True):
            args = parse_args(["--user", "alice"])
        self.assertEqual(args.token, "env-token")
        self.assertEqual(args.user, "alice")
        self.assertIsNone(args.org)

    def test_parse_args_rejects_both_org_and_user(self) -> None:
        with self.assertRaises(SystemExit):
            parse_args(["--org", "my-org", "--user", "alice", "--token", "tok"])


class EnforcementAndAPITests(unittest.TestCase):
    def test_fetch_workflow_definition_decodes_yaml_and_handles_non_dict(self) -> None:
        enforcer = GitHubRulesetEnforcer("owner", "org", "tok")
        encoded = base64.b64encode(b"name: CI\non: pull_request\n").decode("utf-8")
        ok_resp = MagicMock(status_code=200)
        ok_resp.json.return_value = {"content": encoded}

        bad_encoded = base64.b64encode(b"- item1\n- item2\n").decode("utf-8")
        list_resp = MagicMock(status_code=200)
        list_resp.json.return_value = {"content": bad_encoded}

        with patch.object(enforcer.session, "get", side_effect=[ok_resp, list_resp]):
            self.assertEqual(
                enforcer.fetch_workflow_definition(
                    "owner", "repo", ".github/workflows/ci.yml", "main"
                ),
                {"name": "CI", "on": "pull_request"},
            )
            self.assertIsNone(
                enforcer.fetch_workflow_definition(
                    "owner", "repo", ".github/workflows/bad.yml", "main"
                )
            )

    def test_upsert_ruleset_actions(self) -> None:
        enforcer = GitHubRulesetEnforcer("owner", "org", "tok")
        definition = {"name": "Enforced Rules", "rules": [{"type": "deletion"}]}

        with (
            patch.object(enforcer, "find_ruleset", return_value=None),
            patch.object(enforcer, "create_ruleset") as create_mock,
        ):
            self.assertEqual(
                enforcer.upsert_ruleset("repo", definition, dry_run=True),
                "dry_run_create",
            )
            create_mock.assert_not_called()
            self.assertEqual(
                enforcer.upsert_ruleset("repo", definition, dry_run=False),
                "created",
            )
            create_mock.assert_called_once()

        with (
            patch.object(enforcer, "find_ruleset", return_value={"id": 10}),
            patch.object(
                enforcer,
                "get_ruleset",
                return_value={
                    "id": 10,
                    "name": "Enforced Rules",
                    "rules": [{"type": "deletion"}],
                },
            ),
        ):
            self.assertEqual(
                enforcer.upsert_ruleset("repo", definition, dry_run=False),
                "unchanged",
            )

    def test_ensure_ruleset_enforcement_continues_on_repo_error_and_raises_summary(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "default.json").write_text(
                json.dumps(
                    {
                        "name": "Enforced Rules",
                        "source": DEFAULT_TEMPLATE_SOURCE,
                        "rules": [{"type": "deletion"}],
                    }
                ),
                encoding="utf-8",
            )
            (root / "server.json").write_text(
                json.dumps(
                    {
                        "name": "Enforced Rules",
                        "source": "owner/Server",
                        "rules": [
                            {"type": "deletion"},
                            {
                                "type": "required_status_checks",
                                "parameters": {
                                    "strict_required_status_checks_policy": False,
                                    "do_not_enforce_on_create": False,
                                    "required_status_checks": [{"context": "Static"}],
                                },
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )

            repos = [
                Repository(name="archived-repo", default_branch="main", archived=True),
                Repository(name="fork-repo", default_branch="main", fork=True),
                Repository(name="skip-me", default_branch="main"),
                Repository(name="broken-repo", default_branch="main"),
                Repository(name="server", default_branch="main"),
            ]

            with (
                patch.object(
                    GitHubRulesetEnforcer, "list_repositories", return_value=repos
                ),
                patch.object(
                    GitHubRulesetEnforcer,
                    "branch_exists",
                    side_effect=[GitHubAPIError(500, "boom"), True],
                ),
                patch.object(
                    GitHubRulesetEnforcer,
                    "collect_required_checks_for_repository",
                    return_value={"Lint"},
                ),
                patch.object(
                    GitHubRulesetEnforcer,
                    "upsert_ruleset",
                    return_value="updated",
                ) as upsert_mock,
            ):
                with self.assertRaises(RuntimeError):
                    ensure_ruleset_enforcement(
                        "owner",
                        "org",
                        "tok",
                        templates_dir=tmpdir,
                        skip_repositories=["skip-me"],
                    )
                upsert_mock.assert_called_once()
                _, applied_ruleset = upsert_mock.call_args.args[:2]
                status_rule = next(
                    r
                    for r in applied_ruleset["rules"]
                    if r["type"] == "required_status_checks"
                )
                self.assertEqual(
                    status_rule["parameters"]["required_status_checks"],
                    [{"context": "Lint"}, {"context": "Static"}],
                )


if __name__ == "__main__":
    unittest.main()
