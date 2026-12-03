# Unit tests for workflows.rego. Run with: npm run conftest:test
#
# Note the "true" key: that is where the YAML parser puts an unquoted `on:` block. A quoted
# `"on":` keeps the string key, so the trigger tests below cover both keys and all three value
# shapes (map, sequence, bare scalar).
#
# Ported from orchestrator. The deploy fixture pins google-github-actions/auth to a commit SHA
# (orchestrator has @v2): supply_chain.rego shares package main and denies a tag-pinned action
# in a job with id-token: write.
package main

import rego.v1

current_deploy_workflow := {
	"name": "Deploy on merge",
	"true": {"push": {"branches": ["main"]}},
	"jobs": {"deploy": {
		"permissions": {"contents": "read", "id-token": "write"},
		"steps": [
			{
				"name": "Authenticate to Google Cloud (keyless WIF)",
				"uses": "google-github-actions/auth@6fc4af4b145ae7821d527454aa9bd537d1f2dc5f",
				"with": {
					"workload_identity_provider": "${{ secrets.GCP_WIF_PROVIDER }}",
					"service_account": "${{ secrets.GCP_DEPLOY_SA }}",
				},
			},
			{
				"name": "Pull + hot-reload on the prod VM",
				"env": {"SERVICE_DIR": "${{ github.event.repository.name }}"},
				"run": "gcloud compute ssh \"$GCP_VM\" --command=\"... ${DEPLOY_ROOT}/${SERVICE_DIR} ...\"",
			},
			{"name": "Summary", "run": "echo \"Merged ${{ github.sha }} → pulled on ${GCP_VM}.\" >> \"$GITHUB_STEP_SUMMARY\""},
		],
	}},
}

test_current_deploy_workflow_has_no_denials if {
	count(deny) == 0 with input as current_deploy_workflow
}

test_denies_pull_request_target if {
	msgs := deny with input as {"true": {"pull_request_target": null}, "jobs": {}}
	some msg in msgs
	contains(msg, "pull_request_target")
}

test_denies_pull_request_target_in_sequence_form if {
	msgs := deny with input as {"true": ["push", "pull_request_target"], "jobs": {}}
	some msg in msgs
	contains(msg, "pull_request_target")
}

# A workflow author may quote the trigger key. `"on":` parses to the string key, not the boolean
# key, so the denial has to read both spellings or the quoted one becomes a bypass.
test_denies_pull_request_target_under_the_quoted_on_key if {
	msgs := deny with input as {"on": {"pull_request_target": null}, "jobs": {}}
	some msg in msgs
	contains(msg, "pull_request_target")
}

test_denies_pull_request_target_under_the_quoted_on_key_in_sequence_form if {
	msgs := deny with input as {"on": ["push", "pull_request_target"], "jobs": {}}
	some msg in msgs
	contains(msg, "pull_request_target")
}

# `on:` also accepts one bare event name with no map and no list.
test_denies_pull_request_target_in_scalar_form if {
	msgs := deny with input as {"true": "pull_request_target", "jobs": {}}
	some msg in msgs
	contains(msg, "pull_request_target")
}

test_denies_pull_request_target_in_scalar_form_under_the_quoted_on_key if {
	msgs := deny with input as {"on": "pull_request_target", "jobs": {}}
	some msg in msgs
	contains(msg, "pull_request_target")
}

test_allows_a_workflow_with_no_pull_request_target_trigger if {
	count(deny) == 0 with input as {
		"on": ["pull_request"],
		"jobs": {"build": {"permissions": {"contents": "read"}, "steps": [{"run": "echo ok"}]}},
	}
}

# hub#495: the policy gate runs on pull_request_target so that its workflow comes from the base branch.
# That is allowed only with a read-only token and no secret.
read_only_target_workflow := {
	"true": {"pull_request_target": null, "push": {"branches": ["main"]}},
	"permissions": {"contents": "read"},
	"jobs": {"policy": {"runs-on": "ubuntu-latest", "steps": [{"run": "echo ok"}]}},
}

test_allows_pull_request_target_with_a_read_only_token_and_no_secret if {
	count(deny) == 0 with input as read_only_target_workflow
}

test_allows_pull_request_target_with_read_all if {
	count(deny) == 0 with input as object.union(read_only_target_workflow, {"permissions": "read-all"})
}

test_denies_pull_request_target_with_a_write_scope_at_workflow_level if {
	msgs := deny with input as object.union(read_only_target_workflow, {"permissions": {"contents": "read", "pull-requests": "write"}})
	some msg in msgs
	contains(msg, "read-only token")
}

test_denies_pull_request_target_with_a_write_scope_in_a_job if {
	writing_job := {"policy": {"permissions": {"id-token": "write"}, "steps": [{"run": "echo ok"}]}}
	msgs := deny with input as object.union(read_only_target_workflow, {"jobs": writing_job})
	some msg in msgs
	contains(msg, "read-only token")
}

test_denies_pull_request_target_with_write_all if {
	msgs := deny with input as object.union(read_only_target_workflow, {"permissions": "write-all"})
	some msg in msgs
	contains(msg, "read-only token")
}

test_denies_pull_request_target_with_only_job_level_permissions if {
	job_only := {"true": "pull_request_target", "jobs": {"policy": {"permissions": {"contents": "read"}, "steps": [{"run": "echo ok"}]}}}
	msgs := deny with input as job_only
	some msg in msgs
	contains(msg, "read-only token")
}

test_denies_pull_request_target_that_names_a_secret if {
	secret_step := {"policy": {"steps": [{"run": "echo ok", "env": {"TOKEN": "${{ secrets.DEPLOY_TOKEN }}"}}]}}
	msgs := deny with input as object.union(read_only_target_workflow, {"jobs": secret_step})
	some msg in msgs
	contains(msg, "name no secret")
}

test_denies_pull_request_target_that_names_a_secret_by_index if {
	secret_step := {"policy": {"steps": [{"uses": "x/y@6fc4af4b145ae7821d527454aa9bd537d1f2dc5f", "with": {"token": "${{ secrets['DEPLOY_TOKEN'] }}"}}]}}
	msgs := deny with input as object.union(read_only_target_workflow, {"jobs": secret_step})
	some msg in msgs
	contains(msg, "name no secret")
}

test_denies_pull_request_target_that_inherits_secrets if {
	inherit_job := {"call": {"uses": "./.github/workflows/build.yml", "secrets": "inherit"}}
	msgs := deny with input as object.union(read_only_target_workflow, {"jobs": inherit_job})
	some msg in msgs
	contains(msg, "name no secret")
}

test_allows_the_word_secrets_in_plain_text if {
	plain := {"policy": {"steps": [{"name": "no secrets here", "run": "echo the job reads no secrets"}]}}
	count(deny) == 0 with input as object.union(read_only_target_workflow, {"jobs": plain})
}

test_denies_a_job_with_no_permissions if {
	msgs := deny with input as {"jobs": {"build": {"steps": []}}}
	some msg in msgs
	contains(msg, "declares no `permissions:`")
}

test_allows_a_job_covered_by_workflow_level_permissions if {
	covered := {
		"permissions": {"contents": "read"},
		"jobs": {"build": {"steps": []}},
	}
	count(deny) == 0 with input as covered
}

test_denies_github_event_interpolated_into_a_run_script if {
	injected := {"jobs": {"deploy": {
		"permissions": {"contents": "read"},
		"steps": [{"run": "echo ${{ github.event.pull_request.title }}"}],
	}}}
	msgs := deny with input as injected
	some msg in msgs
	contains(msg, "shell-injection sink")
}

test_denies_head_ref_interpolated_into_a_run_script if {
	injected := {"jobs": {"build": {
		"permissions": {"contents": "read"},
		"steps": [{"run": "git checkout ${{ github.head_ref }}"}],
	}}}
	msgs := deny with input as injected
	some msg in msgs
	contains(msg, "shell-injection sink")
}

# Bracket notation reads the same context value as dot notation, so it is the same sink. A pattern
# that matched only the dotted form would be a bypass any PR could write by hand.
test_denies_github_event_in_bracket_notation_interpolated_into_a_run_script if {
	injected := {"jobs": {"deploy": {
		"permissions": {"contents": "read"},
		"steps": [{"run": "echo \"${{ github['event']['pull_request']['title'] }}\""}],
	}}}
	msgs := deny with input as injected
	some msg in msgs
	contains(msg, "shell-injection sink")
}

test_denies_head_ref_in_bracket_notation_interpolated_into_a_run_script if {
	injected := {"jobs": {"build": {
		"permissions": {"contents": "read"},
		"steps": [{"run": "git checkout ${{ github[\"head_ref\"] }}"}],
	}}}
	msgs := deny with input as injected
	some msg in msgs
	contains(msg, "shell-injection sink")
}

test_allows_an_unrelated_bracket_expression_in_a_run_script if {
	safe := {"jobs": {"build": {
		"permissions": {"contents": "read"},
		"steps": [{"run": "echo \"${{ matrix['node-version'] }}\""}],
	}}}
	count(deny) == 0 with input as safe
}

# A function wrapper passes the same value on just as directly, so requiring `github.event` to sit
# right after `${{` would be the same bypass with a different shape.
test_denies_github_event_inside_a_function_wrapper if {
	injected := {"jobs": {"deploy": {
		"permissions": {"contents": "read"},
		"steps": [{"run": "echo \"${{ toJSON(github.event.pull_request.title) }}\""}],
	}}}
	msgs := deny with input as injected
	some msg in msgs
	contains(msg, "shell-injection sink")
}

test_denies_github_event_inside_a_format_wrapper if {
	injected := {"jobs": {"deploy": {
		"permissions": {"contents": "read"},
		"steps": [{"run": "echo \"${{ format('{0}', github.event.issue.body) }}\""}],
	}}}
	msgs := deny with input as injected
	some msg in msgs
	contains(msg, "shell-injection sink")
}

# GitHub resolves context and property names case-insensitively, so an uppercase spelling reaches
# the same attacker-authored value as the lowercase one.
test_denies_uppercase_github_event_interpolated_into_a_run_script if {
	injected := {"jobs": {"build": {
		"permissions": {"contents": "read"},
		"steps": [{"run": "echo \"${{ GITHUB.EVENT.pull_request.title }}\""}],
	}}}
	msgs := deny with input as injected
	some msg in msgs
	contains(msg, "shell-injection sink")
}

test_denies_mixed_case_github_event_interpolated_into_a_run_script if {
	injected := {"jobs": {"build": {
		"permissions": {"contents": "read"},
		"steps": [{"run": "echo \"${{ GitHub.Event.pull_request.title }}\""}],
	}}}
	msgs := deny with input as injected
	some msg in msgs
	contains(msg, "shell-injection sink")
}

test_denies_uppercase_github_event_in_bracket_notation if {
	injected := {"jobs": {"build": {
		"permissions": {"contents": "read"},
		"steps": [{"run": "echo \"${{ GITHUB['EVENT']['pull_request']['title'] }}\""}],
	}}}
	msgs := deny with input as injected
	some msg in msgs
	contains(msg, "shell-injection sink")
}

test_denies_uppercase_github_head_ref_interpolated_into_a_run_script if {
	injected := {"jobs": {"build": {
		"permissions": {"contents": "read"},
		"steps": [{"run": "git checkout ${{ GITHUB.HEAD_REF }}"}],
	}}}
	msgs := deny with input as injected
	some msg in msgs
	contains(msg, "shell-injection sink")
}

test_denies_uppercase_github_event_inside_a_function_wrapper if {
	injected := {"jobs": {"build": {
		"permissions": {"contents": "read"},
		"steps": [{"run": "echo \"${{ toJSON(GITHUB.EVENT.pull_request.title) }}\""}],
	}}}
	msgs := deny with input as injected
	some msg in msgs
	contains(msg, "shell-injection sink")
}

# A `}}` inside a quoted expression string does not end the expression, so the reference past it is
# still substituted by GitHub and has to be a finding here too.
test_denies_github_event_after_a_quoted_double_brace_in_the_format_pattern if {
	injected := {"jobs": {"deploy": {
		"permissions": {"contents": "read"},
		"steps": [{"run": "echo \"${{ format('}}{0}', github.event.pull_request.title) }}\""}],
	}}}
	msgs := deny with input as injected
	some msg in msgs
	contains(msg, "shell-injection sink")
}

# The doubled quote is the expression language's own escape for one literal quote, so it does not
# close the string either.
test_denies_github_event_after_a_quoted_double_brace_with_a_doubled_quote if {
	injected := {"jobs": {"deploy": {
		"permissions": {"contents": "read"},
		"steps": [{"run": "echo \"${{ format('it''s }}{0}', github.event.issue.body) }}\""}],
	}}}
	msgs := deny with input as injected
	some msg in msgs
	contains(msg, "shell-injection sink")
}

test_denies_uppercase_github_event_after_a_quoted_double_brace if {
	injected := {"jobs": {"deploy": {
		"permissions": {"contents": "read"},
		"steps": [{"run": "echo \"${{ format('}}{0}', GITHUB.EVENT.pull_request.title) }}\""}],
	}}}
	msgs := deny with input as injected
	some msg in msgs
	contains(msg, "shell-injection sink")
}

test_allows_a_run_script_that_mentions_github_event_only_in_a_variable_name if {
	safe := {"jobs": {"build": {
		"permissions": {"contents": "read"},
		"steps": [{"run": "echo \"${{ steps.build.outputs.github_event_summary }}\""}],
	}}}
	count(deny) == 0 with input as safe
}

# The case-insensitive match folds the context name only, not the whole script, so an uppercase
# output name that merely contains the words is still safe.
test_allows_an_uppercase_output_name_that_mentions_github_event if {
	safe := {"jobs": {"build": {
		"permissions": {"contents": "read"},
		"steps": [{"run": "echo \"${{ steps.build.outputs.GITHUB_EVENT_SUMMARY }}\""}],
	}}}
	count(deny) == 0 with input as safe
}

# The quoted-string branch has to stop at the `}}` that really closes the expression, otherwise a
# mention of github.event in the shell text after a closed expression would be reported as an
# interpolation of it.
test_allows_a_github_event_mention_in_the_shell_text_after_a_closed_expression if {
	safe := {"jobs": {"build": {
		"permissions": {"contents": "read"},
		"steps": [{"run": "echo \"${{ github.sha }}\" # don't interpolate github.event.title here"}],
	}}}
	count(deny) == 0 with input as safe
}

# A multi-line `run:` script often carries prose apostrophes (`don't`, `it's`). If a quoted string
# could cross a newline, the apostrophe on the earlier line would pair with the one on the later
# line, the `}}` between them would stop terminating an expression, and the real injection past it
# would go unreported. The expression pattern only starts at `${{`, so the apostrophe in shell text
# is never read, and the unbalanced one inside the first expression leaves that expression
# unmatched (GitHub rejects such a workflow) without hiding the second.
test_denies_github_event_after_an_apostrophe_on_an_earlier_line_of_the_script if {
	injected := {"jobs": {"deploy": {
		"permissions": {"contents": "read"},
		"steps": [{"run": "echo \"${{ steps.a.outputs.don't }}\"\necho \"${{ github.event.pull_request.title }}\""}],
	}}}
	msgs := deny with input as injected
	some msg in msgs
	contains(msg, "shell-injection sink")
}

test_allows_github_event_passed_through_env if {
	safe := {"jobs": {"deploy": {
		"permissions": {"contents": "read"},
		"steps": [{
			"env": {"TITLE": "${{ github.event.pull_request.title }}"},
			"run": "echo \"$TITLE\"",
		}],
	}}}
	count(deny) == 0 with input as safe
}

# The safe form stays safe whichever notation carries it into `env:`, because the policy reads the
# `run:` script and not the env mapping.
test_allows_github_event_passed_through_env_in_bracket_notation if {
	safe := {"jobs": {"deploy": {
		"permissions": {"contents": "read"},
		"steps": [{
			"env": {"TITLE": "${{ github['event']['pull_request']['title'] }}"},
			"run": "echo \"$TITLE\"",
		}],
	}}}
	count(deny) == 0 with input as safe
}

# github.sha is a commit id, not authored text, so it must not be treated as an injection sink.
test_allows_github_sha_in_a_run_script if {
	safe := {"jobs": {"deploy": {
		"permissions": {"contents": "read"},
		"steps": [{"run": "echo \"Merged ${{ github.sha }}\""}],
	}}}
	count(deny) == 0 with input as safe
}

test_denies_a_long_lived_gcp_service_account_key if {
	keyed := {"jobs": {"deploy": {
		"permissions": {"contents": "read"},
		"steps": [{
			"uses": "google-github-actions/auth@6fc4af4b145ae7821d527454aa9bd537d1f2dc5f",
			"with": {"credentials_json": "${{ secrets.GCP_SA_KEY }}"},
		}],
	}}}
	msgs := deny with input as keyed
	some msg in msgs
	contains(msg, "long-lived service-account key")
}

test_canary_fires_when_there_are_no_jobs if {
	msgs := deny with input as {"name": "Deploy on merge"}
	some msg in msgs
	contains(msg, "policy is inert")
}

# The `github` context root. The policy allowlists safe properties rather than listing the unsafe
# spellings, so each way of reaching the attacker's text is denied without being named.
test_denies_tojson_of_the_whole_github_context if {
	injected := {"jobs": {"debug": {
		"permissions": {"contents": "read"},
		"steps": [{"run": "echo '${{ toJSON(github) }}'"}],
	}}}
	msgs := deny with input as injected
	some msg in msgs
	contains(msg, "shell-injection sink")
}

test_denies_the_object_filter_over_the_github_context if {
	injected := {"jobs": {"debug": {
		"permissions": {"contents": "read"},
		"steps": [{"run": "echo \"${{ join(github.*.pull_request.title, '') }}\""}],
	}}}
	msgs := deny with input as injected
	some msg in msgs
	contains(msg, "shell-injection sink")
}

test_denies_a_computed_index_into_the_github_context if {
	injected := {"jobs": {"debug": {
		"permissions": {"contents": "read"},
		"steps": [{"run": "echo \"${{ github[format('{0}', 'event')].pull_request.title }}\""}],
	}}}
	msgs := deny with input as injected
	some msg in msgs
	contains(msg, "shell-injection sink")
}

test_denies_a_branch_name_property_of_the_github_context if {
	injected := {"jobs": {"build": {
		"permissions": {"contents": "read"},
		"steps": [{"run": "git checkout ${{ github.ref_name }}"}],
	}}}
	msgs := deny with input as injected
	some msg in msgs
	contains(msg, "shell-injection sink")
}

test_denies_the_github_context_in_a_second_expression_of_the_same_script if {
	injected := {"jobs": {"build": {
		"permissions": {"contents": "read"},
		"steps": [{"run": "echo ${{ github.sha }} ${{ toJSON(github) }}"}],
	}}}
	msgs := deny with input as injected
	some msg in msgs
	contains(msg, "shell-injection sink")
}

test_allows_safe_github_properties_in_a_run_script if {
	safe := {"jobs": {"build": {
		"permissions": {"contents": "read"},
		"steps": [{"run": "echo ${{ github.sha }} ${{ github.repository }} ${{ github.run_id }} ${{ github.event_name }} ${{ GITHUB.ACTOR }}"}],
	}}}
	count(deny) == 0 with input as safe
}

test_allows_a_github_word_inside_a_quoted_string_or_another_context if {
	safe := {"jobs": {"build": {
		"permissions": {"contents": "read"},
		"steps": [{"run": "echo ${{ format('{0} github.com', steps.github.outputs.name) }}"}],
	}}}
	count(deny) == 0 with input as safe
}

test_allows_the_github_context_passed_through_env_with_tojson if {
	safe := {"jobs": {"debug": {
		"permissions": {"contents": "read"},
		"steps": [{
			"env": {"CONTEXT": "${{ toJSON(github) }}"},
			"run": "echo \"$CONTEXT\"",
		}],
	}}}
	count(deny) == 0 with input as safe
}

# hub#495 rule gap A2: a local composite action has `runs:`, not `jobs:`, and is not an inert document.
test_composite_action_is_not_inert if {
	msgs := deny with input as {"runs": {"using": "composite", "steps": [{"run": "echo ok", "shell": "bash"}]}}
	count(msgs) == 0
}

test_document_without_jobs_or_composite_runs_is_still_inert if {
	msgs := deny with input as {"runs": {"using": "node20", "main": "index.js"}}
	some msg in msgs
	contains(msg, "policy is inert")
}

# agency-orchestrator#80: workflow_run and issue_comment get the read-only token rule of pull_request_target.
test_denies_workflow_run_with_a_write_token if {
	writing := {
		"true": {"workflow_run": {"workflows": ["CI"], "types": ["completed"]}},
		"permissions": {"contents": "write"},
		"jobs": {"report": {"steps": [{"run": "echo ok"}]}},
	}
	msgs := deny with input as writing
	some msg in msgs
	contains(msg, "the workflow_run trigger")
	contains(msg, "read-only token")
}

test_denies_issue_comment_with_a_write_scope_in_a_job if {
	writing := {
		"on": ["issue_comment"],
		"permissions": {"contents": "read"},
		"jobs": {"reply": {"permissions": {"pull-requests": "write"}, "steps": [{"run": "echo ok"}]}},
	}
	msgs := deny with input as writing
	some msg in msgs
	contains(msg, "the issue_comment trigger")
}

test_allows_workflow_run_and_issue_comment_with_a_read_only_token if {
	count(deny) == 0 with input as {
		"true": {"workflow_run": {"workflows": ["CI"]}, "issue_comment": {"types": ["created"]}},
		"permissions": {"contents": "read", "actions": "read"},
		"jobs": {"report": {"steps": [{"run": "echo ok"}]}},
	}
}

# agency-orchestrator#80: a composite action's `runs.steps[].run` is read like a workflow's `run:`.
test_denies_github_event_in_a_composite_action_run_script if {
	msgs := deny with input as {"runs": {"using": "composite", "steps": [{
		"shell": "bash",
		"run": "echo ${{ github.event.pull_request.title }}",
	}]}}
	some msg in msgs
	contains(msg, "Composite action")
	contains(msg, "shell-injection sink")
}

test_allows_a_composite_action_run_script_that_reads_env if {
	count(deny) == 0 with input as {"runs": {"using": "composite", "steps": [{
		"shell": "bash",
		"env": {"TITLE": "${{ github.event.pull_request.title }}"},
		"run": "echo \"$TITLE\"",
	}]}}
}

# agency-orchestrator#80: an actions/github-script `with.script` is read with the same allowlist.
test_denies_github_event_in_a_github_script_step if {
	msgs := deny with input as {"jobs": {"comment": {
		"permissions": {"contents": "read"},
		"steps": [{
			"uses": "actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea",
			"with": {"script": "core.info('${{ toJSON(github) }}')"},
		}],
	}}}
	some msg in msgs
	contains(msg, "github-script `script:`")
	contains(msg, "JavaScript-injection sink")
}

test_denies_github_event_in_a_composite_action_github_script_step if {
	msgs := deny with input as {"runs": {"using": "composite", "steps": [{
		"uses": "actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea",
		"with": {"script": "const title = '${{ github.event.issue.title }}'"},
	}]}}
	some msg in msgs
	contains(msg, "Composite action")
	contains(msg, "github-script")
}

test_allows_a_github_script_step_that_reads_process_env if {
	count(deny) == 0 with input as {"jobs": {"comment": {
		"permissions": {"contents": "read"},
		"steps": [{
			"uses": "actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea",
			"env": {"TITLE": "${{ github.event.issue.title }}"},
			"with": {"script": "core.info(process.env.TITLE + ' ${{ github.sha }}')"},
		}],
	}}}
}

test_ignores_a_script_input_of_another_action if {
	count(deny) == 0 with input as {"jobs": {"build": {
		"permissions": {"contents": "read"},
		"steps": [{
			"uses": "example/other-action@60a0d83039c74a4aee543508d2ffcb1c3799cdea",
			"with": {"script": "${{ github.event.issue.title }}"},
		}],
	}}}
}
