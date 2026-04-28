samples = []

def add_sample(x):
    samples.append(x)
    if len(samples) > 1800: # 30 mins window
        samples.pop(0)

def mean():
    if not samples: return 5.0
    return sum(samples) / len(samples)

def stddev():
    if len(samples) < 2: return 1.0
    m = mean()
    variance = sum((x - m) ** 2 for x in samples) / len(samples)
    return max(variance ** 0.5, 0.5) # Minimum 0.5 to avoid division by zero
