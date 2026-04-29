import numpy as np

# Requirement: Compute mean and stddev from a rolling 30-minute window 
# of per-second counts, recalculated every 60 seconds.
samples = []

def add_sample(x):
    """
    Adds a global traffic count sample to the rolling window.
    Window size is 1800 (30 minutes of per-second data).
    """
    samples.append(x)
    if len(samples) > 1800:
        samples.pop(0)

def mean():
    """
    Returns the average traffic rate across the window.
    Floor value of 1.0 to prevent zero-division issues in Z-Score.
    """
    if not samples: 
        return 1.0
    return float(np.mean(samples))

def stddev():
    """
    Returns the standard deviation. 
    A minimum floor of 0.1 is maintained as per 'good practices' 
    to prevent infinite Z-Scores.
    """
    if len(samples) < 2: 
        return 1.0
    
    # Using numpy for better performance on large 1800-item lists
    sd = float(np.std(samples))
    return max(sd, 0.1)

def get_baseline_summary():
    """
    Helper for the Live Metrics UI to show the current health of the learner.
    """
    return {
        "mean": round(mean(), 2),
        "stddev": round(stddev(), 2),
        "window_fill": len(samples)
    }
