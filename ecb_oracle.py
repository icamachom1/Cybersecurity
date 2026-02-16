import requests
import string
import time

BASE_URL = "https://aes.cryptohack.org/ecb_oracle/encrypt/"
BLOCK_SIZE = 16

alphabet = '_'+'@'+'{'+'}'+string.digits+string.ascii_lowercase+string.ascii_uppercase # Standard CTF alphabet + _@{} for flags
session = requests.Session()

# Function which sends payload to server and returns the ciphertext
def oracle(payload: bytes) -> bytes:
    hex_payload = payload.hex()
    url = BASE_URL + hex_payload + '/'
    
    while True:
        r = session.get(url)
        
        if r.status_code == 429:
            print("Rate limited... esperando")
            time.sleep(1)
            continue
        
        if r.status_code != 200:
            print("Error HTTP:", r.status_code)
            print(r.text)
            time.sleep(1)
            continue
        
        try:
            return bytes.fromhex(r.json()['ciphertext'])
        except:
            print("Respuesta no JSON, reintentando...")
            time.sleep(1)


# Function to detect the length of the secret flag
def detect_secret_length():
    base_length = len(oracle(b"A"))

    print("Longitud base del ciphertext:", base_length)
    
    i = 1
    while True:
        data = b"A" * i
        new_length = len(oracle(data))
        
        if new_length > base_length:
            # When the length increases, it means we've added enough padding to push into a new block
            padding_used = i
            break
    
        i += 1
    
    # Calculate the total length of the ciphertext with the padding, and then determine the secret length
    total_cipher_len = base_length
    secret_length = total_cipher_len - padding_used
    
    return secret_length

def attack():
    
    secret_length = detect_secret_length()
    print("Longitud estimada del secreto:", secret_length)
    
    recovered = b""
    
    for i in range(secret_length):
        
        # Prevent rate limiting
        if i % 20 == 0:
            time.sleep(0.2)

        block_index = i // BLOCK_SIZE # Whole division to determine which block we're targeting
        current_position = i % BLOCK_SIZE # Position within the current block
        padding_length = BLOCK_SIZE - (current_position) - 1 # Length up to the byte we're trying to recover

        # When the end of the block is reached, reset the padding to start a new block
        if padding_length < 1:
            padding_length = BLOCK_SIZE
        
        padding = b"A" * padding_length # Build prefix to push the secret byte to the righ position 
        
        ciphertext = oracle(padding)
        
        # Calculate the start and end of the block we want to match against our attempts
        block_start = block_index * BLOCK_SIZE
        block_end = block_start + BLOCK_SIZE
        
        target_block = ciphertext[block_start:block_end] # Extract the block we want to match
        
        for c in alphabet:
            attempt = padding + recovered + c.encode() # Build attempt with known recovered bytes and current character guess
            attempt_cipher = oracle(attempt) # Encrypt attempt 
            
            attempt_block = attempt_cipher[block_start:block_end] # Extract block from attempt to compare with target
            
            if attempt_block == target_block:
                recovered += c.encode() # If a match is found, add the character to the recovered secret
                print("Recuperado:", recovered.decode(errors="ignore"))
                break

    return recovered

if __name__ == "__main__":
    flag = attack()
    print("\nFLAG FINAL:", flag.decode(errors="ignore"))
