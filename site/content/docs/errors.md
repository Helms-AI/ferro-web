# When a sign-in fails

Every failure has a code for your logs and a sentence for the person.

Catch a `SignInFailure`. `code` is the first column, and `localizedDescription` is the second.

| Code | What the person reads |
|---|---|
| `cancelled` | Sign-in was cancelled. |
| `timed_out` | Sign-in took too long. Try again. |
| `browser_did_not_open` | Your browser did not open. Try again. |
| `plan_required` | Your plan for this service does not include this access. |
| `not_offered` | One-click sign-in is not available for this service. |
| `setup_unavailable` | Sign-in setup unavailable. Connect to the internet and try again. |
| `policy_denied` | Your organization has locked this service. |
| `discovery_failed` | The service's sign-in details could not be found. Check your connection and try again. |
| `registration_refused` | The service did not accept this app. An administrator may need to allow it. |
| `token_exchange_failed` | The service did not complete the sign-in (HTTP 500). Try again. |
| `broker_unavailable` | Sign-in service unavailable. Try again later. |
| `could_not_save` | The sign-in could not be saved to Keychain. Unlock it and try again. |
| `state_mismatch` | The browser reply did not match this sign-in. Try again. |
| `issuer_mismatch` | The reply came from a different sign-in service, so it was rejected. |

There is also `denied`, when the person or the service said no.

## These two are for you, not the person

- **`setup_unavailable`** usually means that you haven’t [registered an app](registered-apps) for the service.
- **`not_offered`** means that [`signIn` doesn’t do this service](services#the-other-two). Don’t show a Connect button for it.

## These two can be an attack

`state_mismatch` and `issuer_mismatch` mean that the reply wasn’t the one you asked for. Nothing was saved. One is usually an old browser tab. Many are worth a look.
