import time 
import socket
import pickle
import numpy as np
from tensorflow.keras.models import Sequential
from tensorflow.keras.layers import Dense
from tensorflow.keras.optimizers import Adam
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
import pandas as pd
from dilithium import Dilithium2

# Define the local model
def create_model():
    model = Sequential()
    model.add(Dense(128, input_dim=12, activation='relu'))
    model.add(Dense(64, activation='relu'))
    model.add(Dense(32, activation='relu'))   
    model.add(Dense(1, activation='sigmoid'))  

    # Compile the model
    model.compile(optimizer=Adam(learning_rate=0.001), loss='binary_crossentropy', metrics=['accuracy'])
    return model

# Load dataset and split it into four parts
heart = pd.read_csv('data/heart.csv')
x = heart.iloc[:, 1:-1].values
y = heart.iloc[:, -1].values
x_train, x_test, y_train, y_test = train_test_split(x, y, test_size=0.2, random_state=0)
scaler = StandardScaler()
x_train = scaler.fit_transform(x_train)
x_test = scaler.transform(x_test)

client_id = int(input("Enter client ID (0 to 3): "))
x_train, y_train = x_train[client_id::4], y_train[client_id::4]

# Generate key pair for client
start_time_dilithium = time.time()  # Start timer for Dilithium key generation
pk_client, sk_client = Dilithium2.keygen()
end_time_dilithium = time.time()  # End timer for Dilithium key generation
print(f"Dilithium key generation time: {end_time_dilithium - start_time_dilithium} seconds")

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

        # Train the local model with timing for each epoch
        epoch_times = []
        for epoch in range(10):
            epoch_start_time = time.time()  # Start timer for the epoch
            local_model.fit(x_train, y_train, epochs=1, batch_size=32, verbose=1)
            epoch_end_time = time.time()  # End timer for the epoch
            epoch_times.append(epoch_end_time - epoch_start_time)
            print(f"Epoch {epoch + 1} time: {epoch_times[-1]} seconds")

        # Get updated weights and serialize the updated model
        updated_weights = local_model.get_weights()
        serialized_updated_model = pickle.dumps(updated_weights)

        # Sign the updated model with timing
        start_time_dilithium = time.time()  # Start timer for Dilithium signing
        sig = Dilithium2.sign(sk_client, serialized_updated_model)
        end_time_dilithium = time.time()  # End timer for Dilithium signing
        print(f"Dilithium signing time: {end_time_dilithium - start_time_dilithium} seconds")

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

        # Receive and verify the signature with timing
        sig_len = int.from_bytes(client_socket.recv(4), byteorder='big')
        sig = client_socket.recv(sig_len)

        start_time_dilithium = time.time()  # Start timer for Dilithium verification
        is_valid = Dilithium2.verify(pk_server, aggregated_model, sig)
        end_time_dilithium = time.time()  # End timer for Dilithium verification
        print(f"Dilithium verification time: {end_time_dilithium - start_time_dilithium} seconds")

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
    y_pred = local_model.predict(x_test)
    y_pred_classes = (y_pred > 0.5).astype(int).flatten()  # Convert probabilities to binary class predictions

    # Print evaluation metrics
    print("Accuracy Score:", accuracy_score(y_test, y_pred_classes))
    print("Classification Report:\n", classification_report(y_test, y_pred_classes))
    print("Confusion Matrix:\n", confusion_matrix(y_test, y_pred_classes))

finally:
    client_socket.close()
