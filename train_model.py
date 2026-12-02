import os
import pickle
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline
from sklearn.metrics import accuracy_score
DATASET_PATH = "spam_dataset.csv"
MODEL_FOLDER = "model"
MODEL_PATH = os.path.join(MODEL_FOLDER, "spam_model.pkl")
def train_model():
    # Check whether dataset exists
    if not os.path.exists(DATASET_PATH):
        print("Error: spam_dataset.csv was not found.")
        return
    # Read dataset
    data = pd.read_csv(DATASET_PATH)
    # Remove empty rows
    data = data.dropna(subset=["label", "text"])
    # Separate input and output
    X = data["text"]
    y = data["label"]
    # Split dataset
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=42,
        stratify=y
    )
    # Create ML pipeline
    model = Pipeline([
        (
            "tfidf",
            TfidfVectorizer(
                lowercase=True,
                stop_words="english",
                ngram_range=(1, 2)
            )
        ),
        (
            "classifier",
            MultinomialNB()
        )
    ])
    # Train model
    model.fit(X_train, y_train)
    # Test model
    predictions = model.predict(X_test)
    accuracy = accuracy_score(y_test, predictions)
    print("--------------------------------")
    print("MailGuard ML Model")
    print("--------------------------------")
    print(f"Model Accuracy: {accuracy * 100:.2f}%")
    # Create model folder if it doesn't exist
    os.makedirs(MODEL_FOLDER, exist_ok=True)
    # Save trained model
    with open(MODEL_PATH, "wb") as file:
        pickle.dump(model, file)
    print("Model saved successfully!")
    print(f"Location: {MODEL_PATH}")
if __name__ == "__main__":
    train_model()