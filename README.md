# Federated Learning with Post-Quantum Cryptography

A federated learning implementation that uses **Dilithium** post-quantum digital signatures to secure model updates between clients and server. 

Please use this paper if you need any further information: Q. B. Phan, H. Nguyen, P. D. Ngoc and T. T. Nguyen, "Enhancing Data Security in Federated Learning with Dilithium," 2025 IEEE International Conference on Consumer Electronics (ICCE), Las Vegas, NV, USA, 2025, pp. 1-6, doi: 10.1109/ICCE63647.2025.10929843.

## Overview

This project implements a federated learning system where multiple clients collaboratively train a machine learning model without sharing their raw data. The system uses the **Dilithium2** signature scheme from the `dilithium-py` library to ensure the authenticity and integrity of model updates.

## Features

- **Federated Learning**: Distributed training across 4 clients
- **Post-Quantum Security**: Uses Dilithium2 digital signatures for authentication
- **Two Datasets Supported**:
  - MNIST (handwritten digits)
  - Heart Disease prediction
- **Secure Aggregation**: Server verifies all client updates before aggregation

## Requirements

```bash
pip install tensorflow numpy scikit-learn pandas dilithium-py
```

### Key Dependencies

- `tensorflow` - Neural network training
- `numpy` - Numerical operations
- `scikit-learn` - Data preprocessing
- `pandas` - Data handling
- **`dilithium-py`** - Post-quantum cryptographic signatures

## Project Structure

```
.
├── server.py              # Server for MNIST dataset
├── client.py              # Client for MNIST dataset
├── server_signal.py       # Server for Heart dataset (with timing)
├── clients_signal.py      # Client for Heart dataset (with timing)
├── heart.csv             # Heart disease dataset (required for Heart model)
└── README.md
```

## Usage

### Running with Heart Disease Dataset

**Step 1: Start the Server**
```bash
python server_signal.py
```

**Step 2: Start Clients** (in 4 separate terminals)
```bash
# Terminal 1
python clients_signal.py
# Enter client ID: 0

# Terminal 2
python clients_signal.py
# Enter client ID: 1

# Terminal 3
python clients_signal.py
# Enter client ID: 2

# Terminal 4
python clients_signal.py
# Enter client ID: 3
```

## How It Works

1. **Key Generation**: Both server and clients generate Dilithium2 key pairs
2. **Model Distribution**: Server sends the global model to all clients
3. **Local Training**: Each client trains on their local data partition
4. **Signature & Upload**: Clients sign their updated models and send to server
5. **Verification**: Server verifies signatures before accepting updates
6. **Aggregation**: Server averages verified client models
7. **Distribution**: Server signs and sends aggregated model back to clients
8. **Iteration**: Process repeats for 10 rounds

## Security

This project uses **Dilithium2** from the `dilithium-py` library, which is a post-quantum digital signature scheme selected by NIST for standardization. Dilithium provides:

- **Authentication**: Ensures model updates come from legitimate clients
- **Integrity**: Detects any tampering with model updates
- **Post-Quantum Security**: Resistant to attacks from quantum computers

### Acknowledgments

- **dilithium-py**: Python implementation of the Dilithium post-quantum signature scheme
  - GitHub: [https://github.com/cryptocode/dilithium-py](https://github.com/cryptocode/dilithium-py)

## Performance Monitoring

The `*_signal.py` files include timing measurements for:
- Key generation time
- Signing time
- Verification time
- Training epoch time
- Full iteration time

## Notes

- The server listens on `localhost:10000`
- Each client gets 1/4 of the training data
- Training runs for 10 federated rounds
- The final model is evaluated on test data by each client

## License

This project is for educational and research purposes.
