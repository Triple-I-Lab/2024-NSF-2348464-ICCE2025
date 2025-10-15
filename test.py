from dilithium import Dilithium2

# Generate key pair
pk, sk = Dilithium2.keygen()

print(len(pk))
# Original message
msg = b"Your message signed by Dilithium"

# Sign the message
sig = Dilithium2.sign(sk, msg)

# Verify the signature
is_valid = Dilithium2.verify(pk, msg, sig)

# Print the results
print(f"Message: {msg}")
print(f"Signature: {sig[:10]}")
print(f"Signature valid: {is_valid}")

# Verification will fail with the wrong msg or pk
print(Dilithium2.verify(pk, b"", sig))
pk_new, sk_new = Dilithium2.keygen()
print(Dilithium2.verify(pk_new, msg, sig))
