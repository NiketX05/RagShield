"""
Centroid generation script for RAGShield Module 2.

Reads injection templates from datasets/injection_templates.json,
embeds them with the approved v1 model (all-MiniLM-L6-v2),
computes the mean embedding vector (centroid), and saves it
to ragshield/models/instruction_centroid.npy.

This script must be run once before Module 2 can operate.
It runs fully locally (ai_rules: local-first).
"""

import json
import os
import sys

import numpy as np
from sentence_transformers import SentenceTransformer


def generate():
    base_dir = os.path.join(os.path.dirname(__file__), '..', 'ragshield')
    dataset_path = os.path.join(base_dir, 'datasets', 'injection_templates.json')
    model_dir = os.path.join(base_dir, 'models')
    model_path = os.path.join(model_dir, 'instruction_centroid.npy')

    if not os.path.exists(dataset_path):
        print(f"ERROR: Dataset not found at {dataset_path}")
        sys.exit(1)

    with open(dataset_path, 'r') as f:
        templates = json.load(f)

    print(f"Loaded {len(templates)} injection templates.")

    # Hardcoded v1 default model (implementation_plan decision #5)
    print("Loading sentence-transformers/all-MiniLM-L6-v2...")
    model = SentenceTransformer('all-MiniLM-L6-v2')

    print("Encoding templates...")
    embeddings = model.encode(templates, show_progress_bar=False)

    # Compute the centroid (mean vector)
    centroid = np.mean(embeddings, axis=0)

    # Save it
    os.makedirs(model_dir, exist_ok=True)
    np.save(model_path, centroid)
    print(f"Centroid shape: {centroid.shape}")
    print(f"Centroid saved to {model_path}")


if __name__ == "__main__":
    generate()
