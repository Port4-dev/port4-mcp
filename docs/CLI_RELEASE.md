# Port4 CLI release checklist

The CLI version comes from `packages/port4-mcp/package.json`; the private root package and its lockfile have their own version. Use the npm examples pinned to the release only after it has been published.

## Verify a candidate without publishing

Use Node 24 and run `bash scripts/check-cli-package.sh "$(mktemp -d)"` from the repo root. This packs the actual package, installs it as a consumer would, then checks the installed version and runs the CLI self-test without enabling wallet signing or moving funds. Verify the main branch CI checks too.

## One-time setup (npm and GitHub maintainer)

1. Create the GitHub environment `npm-production`, restrict it to `main`, and require a reviewer if the GitHub plan supports that control.
2. In the npm settings for the existing `port4-mcp` package, [configure GitHub Actions as a trusted publisher](https://docs.npmjs.com/trusted-publishers/): owner `Port4-dev`, repository `port4-mcp`, workflow `release-cli.yml`, environment `npm-production`. Permit `npm publish`. No npm access token is needed.

## Publish a reviewed version

After merge and green CI, dispatch **Release Port4 CLI** on `main` with the exact reviewed version, currently `1.1.0`. The job publishes only the packed artifact it tested and refuses a version mismatch. No push or merge publishes automatically. Confirm the result with:

```sh
npm view port4-mcp@1.1.0 version
npx -y port4-mcp@1.1.0 --self-test
```

Tag the reviewed commit as `port4-mcp-v1.1.0` after verifying the registry artifact. This workflow does not deploy the website or a Worker.
