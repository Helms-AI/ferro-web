# The command line

It lists services and checks itself. It doesn’t sign in.

Build it with [Ferro](https://github.com/Helms-AI/ferro) (it was tried with 0.5.2), in the `ferro-web` folder:

```sh
ferro build pkg/connectors -o ferro-web-connectors
```

## What works

```sh
./ferro-web-connectors list --catalog catalog/providers.json
```

This prints the twelve services as JSON. Without `--catalog`, the list is empty.

```sh
./ferro-web-connectors tck
```

This runs the package’s own checks and prints `"all_passed":true`. `status` prints the version, and `help` lists the commands.

## What only looks as if it works

In version 0.3.0 these print `"ok":true` and do nothing:

| Command | What it says | What it does |
|---|---|---|
| `connect` | `"action":"connect"` | No browser opens, and nothing is saved. |
| `disconnect` | `"revoked":true` | Nothing is revoked or removed. |
| `token` | `"token_redacted":true` | It doesn’t look for a token. |
| `call` | `"proxied":true` | No request is sent. |
| `add` | The new account | The account isn’t saved. |

Don’t build on them. Use the Swift package for real sign-ins.
