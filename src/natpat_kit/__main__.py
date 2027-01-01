"""Manage the people who can use an app, from its server.

It uses the app's own settings, ACCOUNTS_DB and PUBLIC_URL. With npd, name these
under [commands] in npd.toml and run `npd run <app> invite`.
"""
import argparse
import sys

from natpat_kit.accounts import JOIN_SECONDS, DAY, AccountError, Accounts

LASTS = f"It works once, for {JOIN_SECONDS // DAY} days."


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="natpat_kit", description=(__doc__ or "").split("\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("setup", help="a link for the first person, if nobody has joined")
    p = sub.add_parser("invite", help="a link for someone new to join with")
    p.add_argument("name", nargs="?", help="a suggestion they can change")
    sub.add_parser("people", help="list everyone")
    p = sub.add_parser("reset", help="a link for someone to get back in with")
    p.add_argument("who", help="their name, or number such as '#2'")
    p = sub.add_parser("remove", help="lock someone out, and keep their data")
    p.add_argument("who", help="their name, or number such as '#2'")
    args = parser.parse_args(argv)
    try:
        accounts = Accounts()
        # None while the app keeps its own passwords.
        elsewhere = getattr(accounts.identity, "name", None)
        if args.command == "setup" and elsewhere:
            print(f"People sign in with {elsewhere}, so there is nothing to set up here.")
        elif args.command == "setup":
            link = accounts.setup()
            print(f"Open this to make your account. {LASTS}\n\n  {link}\n" if link
                  else "There are accounts already, so there is nothing to set up.")
        elif args.command == "invite":
            print(f"Send them this link. {LASTS}\n\n  {accounts.invite(args.name)}\n")
        elif args.command == "reset":
            does = f"sign in with {elsewhere} as" if elsewhere else "choose a new password for"
            print(f"Whoever opens this can {does} {args.who}. {LASTS}\n\n"
                  f"  {accounts.reset(args.who)}\n")
        elif args.command == "remove":
            person = accounts.remove(args.who)
            print(f"{person.name or 'That invitation'} can no longer get in. Their data is still "
                  f"there, and `reset '#{person.id}'` lets them back in.")
        else:
            for p in accounts.people():
                state = "removed" if p.removed else "invited" if not p.joined else (
                    "still has a password here" if elsewhere and accounts.has_password(p.id) else "")
                print(f"#{p.id:<4}{p.name or '-':<24}{state}".rstrip())
    except (AccountError, RuntimeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
