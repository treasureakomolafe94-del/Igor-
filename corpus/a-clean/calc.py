import sys

def calc(a, op, b):
    return {"+": a + b, "-": a - b, "*": a * b}[op]

if __name__ == "__main__":
    print(calc(float(sys.argv[1]), sys.argv[2], float(sys.argv[3])))
