# Sign out

Forget the sign-in here, and tell the service.

```swift
import FerroWebConnectorsKit
import FerroWebConnectorsOAuth

func signOut(_ account: AccountHandleID, signIn: ConnectorSignInCoordinator) async {
    switch await signIn.disconnect(account) {
    case .revoked: print("Signed out.")
    case .removedOnThisMacOnly: print("Signed out on this Mac. The service didn't confirm.")
    case .wasNotConnected: print("That account wasn't connected.")
    case .accountRecordNotRemoved: print("The sign-in is gone, but its name is still in the list.")
    }
}
```

It removes the sign-in from this Mac first, and then asks the service to end the session. So it works offline too.

## Tell people the difference

After `.removedOnThisMacOnly` the service may still list your app. People can remove it there, on the service’s page for connected apps.
