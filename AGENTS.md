# Guidance for coding agents

This file is for AI coding agents (Claude Code, Cursor, Codex, Copilot, ...) working in this repository. Humans should read CONTRIBUTING.md.

## Repository layout

- `lib/fluent/plugin/out_opensearch.rb` - the `opensearch` output
- `lib/fluent/plugin/out_opensearch_data_stream.rb` - the `opensearch_data_stream` output. It inherits from the `opensearch` output, but it has its own `write` and does not use `opensearch_error_handler.rb`. When you fix one output, check if the other has the same problem. Test each output that you change.
- `lib/fluent/plugin/in_opensearch.rb` - the `opensearch` input
- `lib/fluent/plugin/filter_opensearch_genid.rb` - the `opensearch_genid` filter
- `test/` - tests written with test-unit
- `README.md` and `README.*.md` - user documentation

## Developing

- Install: `bundle install`
- Run all tests: `bundle exec rake test`. This takes several minutes.
- Run one file: `bundle exec ruby -Ilib -Itest test/plugin/test_out_opensearch_data_stream.rb`. Add `--name=/pattern/` to run only the matching tests.
- The tests need no OpenSearch server. WebMock blocks real connections, so stub every HTTP request.
- Do not invent parameters. Check the `config_param` and `config_section` declarations under `lib/`. If a README file differs from the code, follow the code and report the difference.

## Conventions

- Every commit needs a DCO sign-off (`git commit -s`).
- Keep each pull request focused on one problem or feature. Do not add unrelated log messages, refactoring or reformatting.
- Keep existing configurations working as before. If a change in their behavior is unavoidable, explain it in the pull request.
- Add or update tests under `test/` for behavior changes. Run all tests before you open a pull request.
- Update the README files and their table of contents when you add a parameter or change what users see.
- Do not change `History.md` or the version in the gemspec.
- CI runs the tests on Linux, macOS and Windows. Assume your change must work on Windows.

## Issues and pull requests

- Report a bug only after you reproduce it. Include a minimal configuration, the steps and the actual output. Remove passwords and other secrets from them.
- Blank issues are disabled. Use `.github/ISSUE_TEMPLATE/bug_report.yaml` or `.github/ISSUE_TEMPLATE/feature_request.yaml` and answer every required field.
- `gh issue create --body` skips these forms. Write the field names of the form as headings in the body, for example `### Describe the bug` and `### To Reproduce`.
- Questions belong in [Discussions](https://github.com/fluent/fluentd/discussions), not in issues.
- Before you open a pull request, go through the checklist in `.github/PULL_REQUEST_TEMPLATE/pull_request_template.md`. Mark an item only after you verify it.
- In a pull request, explain why the change is needed and how it solves the problem. Describe only what the final diff does.
