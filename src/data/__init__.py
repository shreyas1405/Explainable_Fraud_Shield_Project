"""Data generation module for the Explainable Real-Time Fraud Shield."""
from .generate_upi import (
    generate_legitimate_transaction,
    generate_fraudulent_transaction,
    generate_user_history,
    generate_test_dataset
)
from .generate_voice import (
    generate_legitimate_call,
    generate_fraudulent_call,
    generate_voice_dataset
)
from .generate_text import (
    generate_legitimate_text,
    generate_fraudulent_text,
    generate_text_dataset
)
