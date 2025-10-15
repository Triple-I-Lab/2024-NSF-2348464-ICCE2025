import socket
import pickle
import numpy as np
from tensorflow.keras.models import Sequential
from tensorflow.keras.layers import Dense, Flatten
from tensorflow.keras.losses import SparseCategoricalCrossentropy
from dilithium import Dilithium2

# Define the global model
def create_model():
    model = Sequential([
        Flatten(input_shape=(28, 28)),
        Dense(128, activation='relu'),
        Dense(10, activation='softmax')
    ])
    model.compile(optimizer='adam', loss=SparseCategoricalCrossentropy(from_logits=True), metrics=['accuracy'])
    return model

# Generate key pair for global model
pk_server, sk_server = Dilithium2.keygen()

# Create and serialize the model
global_model = create_model()
global_weights = global_model.get_weights()

# Helper function to aggregate weights
def aggregate_weights(global_weights, client_weights):
    new_weights = []
    for layer in zip(global_weights, *client_weights):
        new_layer = np.mean(layer, axis=0)
        new_weights.append(new_layer)
    return new_weights

# Create a TCP/IP socket
server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server_address = ('localhost', 10000)
server_socket.bind(server_address)
server_socket.listen(4)
print("Waiting for connections...")

for iteration in range(10):
    print(f"--- Iteration {iteration + 1} ---")

    connections = []
    client_pks = []

    # Accept connections from four clients
    for _ in range(4):
        connection, client_address = server_socket.accept()
        connections.append(connection)
        print(f"Connection from {client_address}")

        # Send public key
        connection.sendall(pk_server)

        # Serialize and send global model
        serialized_model = pickle.dumps(global_weights)
        connection.sendall(len(serialized_model).to_bytes(4, byteorder='big'))
        connection.sendall(serialized_model)

    client_weights = []

    for connection in connections:
        # Receive client public key
        pk_client = connection.recv(1312)
        client_pks.append(pk_client)

        # Receive updated model length and updated model
        updated_model_len = int.from_bytes(connection.recv(4), byteorder='big')
        updated_model = b""
        while len(updated_model) < updated_model_len:
            packet = connection.recv(min(updated_model_len - len(updated_model), 4096))
            if not packet:
                break
            updated_model += packet

        updated_weights = pickle.loads(updated_model)

        # Receive and verify the signature
        sig_len = int.from_bytes(connection.recv(4), byteorder='big')
        sig = connection.recv(sig_len)
        is_valid = Dilithium2.verify(pk_client, updated_model, sig)

        if is_valid:
            client_weights.append(updated_weights)
            print("Client model received and verified successfully.")
        else:
            print("Verification failed.")

    # Aggregate client models
    if client_weights:
        global_weights = aggregate_weights(global_weights, client_weights)
        global_model.set_weights(global_weights)

    # Sign the aggregated model
    serialized_aggregated_model = pickle.dumps(global_weights)
    sig = Dilithium2.sign(sk_server, serialized_aggregated_model)

    # Send the aggregated model back to clients
    for connection in connections:
        connection.sendall(len(serialized_aggregated_model).to_bytes(4, byteorder='big'))
        connection.sendall(serialized_aggregated_model)
        connection.sendall(len(sig).to_bytes(4, byteorder='big'))
        connection.sendall(sig)
        connection.close()

# Final step: Send the final model to the clients without signing
final_connections = []
for _ in range(4):
    connection, client_address = server_socket.accept()
    final_connections.append(connection)
    print(f"Final connection from {client_address}")

    # Send the final aggregated model
    serialized_model = pickle.dumps(global_weights)
    connection.sendall(len(serialized_model).to_bytes(4, byteorder='big'))
    connection.sendall(serialized_model)

    connection.close()

server_socket.close()
