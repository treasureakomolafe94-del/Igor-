import sys
items = []
if __name__ == "__main__":
    if sys.argv[1:2] == ["add"]:
        items.append(sys.argv[2]); print(items)
