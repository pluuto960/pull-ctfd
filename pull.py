"""Pull challenges from CTFd into this repo's folder format (read-only; never submits flags).

    python pull.py                                   # uses CTFD_URL / CTFD_TOKEN from .env
    python pull.py --url https://ctf.example --token XXXX
    python pull.py --out challenges --unlock-free-hints

Each challenge becomes challenges/<Category>/<slug>/ with prompt.txt + its files
(grouped by category, e.g. challenges/Crypto/<slug>/), ready for
    python run.py .\\challenges\\<Category>\\<slug>

Re-runnable: it adds new challenges and files, and by default won't overwrite a prompt.txt
you edited by hand (use --force to regenerate prompts).
"""
import argparse
import os
import sys
from pathlib import Path

from dotenv import load_dotenv

from src.ctfd import CTFd


def main():
    load_dotenv()
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="challenges", help="folder to write challenges into")
    ap.add_argument("--url", default=os.environ.get("CTFD_URL"))
    ap.add_argument("--token", default=os.environ.get("CTFD_TOKEN", ""))
    ap.add_argument("--username", default=os.environ.get("CTFD_USER", ""))
    ap.add_argument("--password", default=os.environ.get("CTFD_PASS", ""))
    ap.add_argument("--force", action="store_true", help="regenerate prompt.txt files too")
    ap.add_argument("--unlock-free-hints", action="store_true",
                    help="unlock cost-0 hints on CTFd and include them (a write to CTFd)")
    args = ap.parse_args()
    if not args.url:
        ap.error("no CTFd URL: set CTFD_URL in .env or pass --url")
    if not args.token and not args.username:
        ap.error("no credentials: set CTFD_TOKEN (or CTFD_USER/CTFD_PASS) in .env")

    try:
        ctfd = CTFd(args.url, token=args.token, username=args.username, password=args.password)
        challenges = ctfd.challenges()
    except Exception as e:
        sys.exit(f"Could not read challenges from CTFd:\n{e}")

    out = Path(args.out)
    print(f"{len(challenges)} challenges visible at {args.url}")
    pulled = 0
    for c in challenges:
        try:
            folder = ctfd.pull(c["id"], out, unlock_free_hints=args.unlock_free_hints,
                               force=args.force)
        except Exception as e:
            print(f"  ! {c.get('name', c['id'])}: {e}")
            continue
        if folder:
            pulled += 1
            print(f"  {str(c.get('category', '?')):12} {c.get('name', '?'):40} -> {folder.relative_to(out)}")
    print(f"\nPulled {pulled} challenge(s) into {out}/")
    print(f"Solve one with:  python run.py {out}{os.sep}<slug>")


if __name__ == "__main__":
    main()
