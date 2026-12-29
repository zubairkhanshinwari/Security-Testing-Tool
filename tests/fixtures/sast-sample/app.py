import os
import pickle

def handle(cmd, blob):
    os.system(cmd)
    return pickle.loads(blob)
