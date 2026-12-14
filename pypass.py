import secrets
import string
import argparse

def generate_password(length=16, upper=True, lower=True, digits=True, symbols=True):
    """Generate a cryptographically secure password."""
    pools = []
    if upper:   pools.append(string.ascii_uppercase)
    if lower:   pools.append(string.ascii_lowercase)
    if digits:  pools.append(string.digits)
    if symbols: pools.append(string.punctuation)
    
    if not pools:
        raise ValueError("At least one character set must be selected.")
    if length < len(pools):
        raise ValueError(f"Length must be ≥ {len(pools)} to include all selected types.")
    
    # One character from each pool, then fill randomly
    password = [secrets.choice(pool) for pool in pools]
    all_chars = ''.join(pools)
    password += [secrets.choice(all_chars) for _ in range(length - len(password))]
    
    secrets.SystemRandom().shuffle(password)
    return ''.join(password)


def check_strength(password):
    """Rough password strength estimate (entropy in bits)."""
    import math
    pool_size = 0
    if any(c in string.ascii_uppercase for c in password): pool_size += 26
    if any(c in string.ascii_lowercase for c in password): pool_size += 26
    if any(c in string.digits for c in password):          pool_size += 10
    if any(c in string.punctuation for c in password):     pool_size += 32
    
    entropy = len(password) * math.log2(pool_size) if pool_size else 0
    
    if entropy < 40:   label = "Weak"
    elif entropy < 60: label = "Fair"
    elif entropy < 80: label = "Strong"
    else:              label = "Very Strong"
    return entropy, label


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Secure Password Generator")
    parser.add_argument("-l", "--length", type=int, default=16, help="Password length (default: 16)")
    parser.add_argument("-n", "--count", type=int, default=1, help="Number of passwords to generate")
    parser.add_argument("--no-upper", action="store_true", help="Exclude uppercase letters")
    parser.add_argument("--no-lower", action="store_true", help="Exclude lowercase letters")
    parser.add_argument("--no-digits", action="store_true", help="Exclude digits")
    parser.add_argument("--no-symbols", action="store_true", help="Exclude symbols")
    args = parser.parse_args()
    
    for _ in range(args.count):
        pwd = generate_password(
            length=args.length,
            upper=not args.no_upper,
            lower=not args.no_lower,
            digits=not args.no_digits,
            symbols=not args.no_symbols,
        )
        entropy, label = check_strength(pwd)
        print(f"{pwd}  [{label}, ~{entropy:.0f} bits]")
