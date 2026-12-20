"""Download the NSL-KDD dataset (KDDTrain+ / KDDTest+) into data/."""
from pathlib import Path
import urllib.request

BASE = "https://raw.githubusercontent.com/jmnwong/NSL-KDD-Dataset/master/"
FILES = ["KDDTrain+.txt", "KDDTest+.txt"]
DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def main() -> None:
    DATA_DIR.mkdir(exist_ok=True)
    for name in FILES:
        dest = DATA_DIR / name
        if dest.exists():
            print(f"{name} already present")
            continue
        print(f"Downloading {name} ...")
        urllib.request.urlretrieve(BASE + name, dest)
    print("Done.")


if __name__ == "__main__":
    main()
