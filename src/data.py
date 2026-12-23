from pathlib import Path

import numpy as np
import pandas as pd

DATA_DIR = Path(__file__).resolve().parent.parent / "data" / "MachineLearningCVE"

#takes a file name and gives back a cleaned df
def load_clean(filename):
    """Load one CIC-IDS2017 CSV and apply the cleaning from 01_explore."""
    df = pd.read_csv(DATA_DIR / filename)
    df.columns = df.columns.str.strip()
    df = df.replace([np.inf, -np.inf], np.nan).dropna()
    df = df[df["Flow Duration"] >= 0]
    constant = df.columns[df.nunique() == 1]
    df = df.drop(columns=constant)
    return df