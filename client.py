import socket
import pickle
import numpy as np
from tensorflow.keras.datasets import mnist
from tensorflow.keras.utils import to_categorical
from tensorflow.keras.models import Sequential
from tensorflow.keras.layers import Dense, Flatten
from tensorflow.keras.losses import SparseCategoricalCrossentropy
from dilithium import Dilithium2

# Define the local model
def create_model():
    model = Sequential([
        Flatten(input_shape=(28, 28)),
        Dense(128, activation='relu'),
        Dense(10, activation='softmax')
    ])
    model.compile(optimizer='adam', loss=SparseCategoricalCrossentropy(from_logits=True), metrics=['accuracy'])
    return model

# Load MNIST dataset and split it into four parts
(x_train, y_train), (x_test, y_test) = mnist.load_data()
x_train = x_train / 255.0
x_test = x_test / 255.0
client_id = int(input("Enter client ID (0 to 3): "))
x_train, y_train = x_train[client_id::4], y_train[client_id::4]

# Generate key pair for client
pk_client, sk_client = Dilithium2.keygen()

for iteration in range(10):
    # Create a TCP/IP socket
    client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_address = ('localhost', 10000)
    client_socket.connect(server_address)

    try:
        # Receive public key
        pk_server = client_socket.recv(1312)  # Assuming the public key size is 1184 bytes

        # Receive global model length and global model
        global_model_len = int.from_bytes(client_socket.recv(4), byteorder='big')
        global_model = b""
        while len(global_model) < global_model_len:
            packet = client_socket.recv(min(global_model_len - len(global_model), 4096))
            if not packet:
                break
            global_model += packet
        global_weights = pickle.loads(global_model)

        # Set the global model weights to the local model
        local_model = create_model()
        local_model.set_weights(global_weights)

        # Train the local model
        local_model.fit(x_train, y_train, epochs=10, batch_size=32, verbose=1)

        # Get updated weights and serialize the updated model
        updated_weights = local_model.get_weights()
        serialized_updated_model = pickle.dumps(updated_weights)

        # Sign the updated model
        sig = Dilithium2.sign(sk_client, serialized_updated_model)

        # Send updated model and signature
        client_socket.sendall(pk_client)
        client_socket.sendall(len(serialized_updated_model).to_bytes(4, byteorder='big'))
        client_socket.sendall(serialized_updated_model)
        client_socket.sendall(len(sig).to_bytes(4, byteorder='big'))
        client_socket.sendall(sig)

        # Receive aggregated model length and aggregated model
        aggregated_model_len = int.from_bytes(client_socket.recv(4), byteorder='big')
        aggregated_model = b""
        while len(aggregated_model) < aggregated_model_len:
            packet = client_socket.recv(min(aggregated_model_len - len(aggregated_model), 4096))
            if not packet:
                break
            aggregated_model += packet
        aggregated_weights = pickle.loads(aggregated_model)

        # Receive and verify the signature
        sig_len = int.from_bytes(client_socket.recv(4), byteorder='big')
        sig = client_socket.recv(sig_len)
        is_valid = Dilithium2.verify(pk_server, aggregated_model, sig)

        if is_valid:
            global_weights = aggregated_weights
            print(f"Iteration {iteration + 1}: Aggregated model received and verified successfully.")
        else:
            print(f"Iteration {iteration + 1}: Verification failed.")

    finally:
        client_socket.close()

# Final step: Receive the final model and make predictions without verification
client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server_address = ('localhost', 10000)
client_socket.connect(server_address)

try:
    # Receive final model length and final model
    final_model_len = int.from_bytes(client_socket.recv(4), byteorder='big')
    final_model = b""
    while len(final_model) < final_model_len:
        packet = client_socket.recv(min(final_model_len - len(final_model), 4096))
        if not packet:
            break
        final_model += packet
    final_weights = pickle.loads(final_model)

    local_model.set_weights(final_weights)
    print("Final model received successfully.")

    # Evaluate the model on test data
    loss, accuracy = local_model.evaluate(x_test, y_test, verbose=1)
    print(f"Test loss: {loss}")
    print(f"Test accuracy: {accuracy}")

finally:
    client_socket.close()
