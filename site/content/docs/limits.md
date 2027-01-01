# Known limits

What version 0.3.0 doesn’t do.

## Only the Swift package signs in

The command line [says that it does](command-line#what-only-looks-as-if-it-works), and doesn’t. The Ferro packages hold the rules and the checks, but no working browser sign-in.

## Ten of the twelve services

`signIn` answers `not_offered` for Claude Design and S3-Compatible. Six of the other ten need [an app that you register](registered-apps).

## macOS 14 and later only

There is no version for iOS, Windows or Linux.

## Not every service was tried for this page

The package’s own tests use a stand-in server. The samples here were compiled, and the ones that need nobody to sign in were also run. Try each service that you offer with a real account.

## The permissions are fixed

The list of services decides what each sign-in asks for. To ask for less, give `SignInEnvironment` a list of your own.

## Your app can see the token

The account list holds no tokens, but `accessToken(for:)` hands one to your app. The separate helper that would keep them out of apps isn’t part of the package. Only the contract for it is.

## More in the repository

`ferro-web` also holds a web framework in Ferro, in `pkg/framework`. It is at an early stage, and these pages don’t cover it.

## No licence yet

The repository has no licence file. Ask before you ship it in something of your own.
