# =========================
# S-BOX & RCON
# =========================
s_box = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
]

rcon = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1B,0x36]

# =========================
# HELPER FUNCTIONS
# =========================
def text_to_matrix(text):
    matrix = [[], [], [], []]
    for i in range(16):
        matrix[i % 4].append(text[i])
    return matrix

def matrix_to_text(matrix):
    result = []
    for col in range(4):
        for row in range(4):
            result.append(matrix[row][col])
    return result

def print_comparison(states, labels):
    """Mencetak matriks secara horizontal (seperti tabel di gambar)"""
    header = ""
    for label in labels:
        header += f"{label:^16} | "
    print(header)
    print("-" * len(header))

    for row in range(4):
        line = ""
        for state in states:
            row_str = " ".join(f"{b:02x}" for b in state[row])
            line += f" {row_str:^14} | "
        print(line)

# =========================
# AES OPERATIONS
# =========================
def add_round_key(state, key):
    for i in range(4):
        for j in range(4):
            state[i][j] ^= key[i][j]

def sub_bytes(state):
    for i in range(4):
        for j in range(4):
            state[i][j] = s_box[state[i][j]]

def shift_rows(state):
    state[1] = state[1][1:] + state[1][:1]
    state[2] = state[2][2:] + state[2][:2]
    state[3] = state[3][3:] + state[3][:3]

def gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1: p ^= a
        hi_bit = a & 0x80
        a <<= 1
        if hi_bit: a ^= 0x1b
        a &= 0xff
        b >>= 1
    return p

def mix_columns(state):
    for j in range(4):
        a = [state[i][j] for i in range(4)]
        state[0][j] = gmul(a[0],2) ^ gmul(a[1],3) ^ a[2] ^ a[3]
        state[1][j] = a[0] ^ gmul(a[1],2) ^ gmul(a[2],3) ^ a[3]
        state[2][j] = a[0] ^ a[1] ^ gmul(a[2],2) ^ gmul(a[3],3)
        state[3][j] = gmul(a[0],3) ^ a[1] ^ a[2] ^ gmul(a[3],2)

def key_expansion(key):
    key_symbols = key[:]
    words = []
    for i in range(4):
        words.append(key_symbols[4*i:4*(i+1)])
    for i in range(4, 44):
        temp = words[i-1][:]
        if i % 4 == 0:
            temp = temp[1:] + temp[:1]
            temp = [s_box[b] for b in temp]
            temp[0] ^= rcon[(i//4)-1]
        word = [words[i-4][j] ^ temp[j] for j in range(4)]
        words.append(word)
    
    round_keys = []
    for r in range(11):
        round_key = [[],[],[],[]]
        for c in range(4):
            word = words[r*4 + c]
            for row in range(4):
                round_key[row].append(word[row])
        round_keys.append(round_key)
    return round_keys

# =========================
# MAIN ENCRYPTION PROCESS
# =========================
def aes_encrypt(plaintext, key):
    state = text_to_matrix(plaintext)
    round_keys = key_expansion(key)

    print("\n" + "="*85)
    print(f"{'INITIAL ROUND':^85}")
    print("="*85)
    st_input = [row[:] for row in state]
    add_round_key(state, round_keys[0])
    print_comparison([st_input, round_keys[0], state], ["Input Text", "AddRoundKey 0", "Output State"])

    for r in range(1, 10):
        print("\n" + "="*85)
        print(f"{'ROUND ' + str(r):^85}")
        print("="*85)
        st_start = [row[:] for row in state]
        sub_bytes(state)
        st_sub = [row[:] for row in state]
        shift_rows(state)
        st_shift = [row[:] for row in state]
        mix_columns(state)
        st_mix = [row[:] for row in state]
        add_round_key(state, round_keys[r])
        
        print_comparison([st_start, st_sub, st_shift, st_mix, state], 
                         ["Start", "SubBytes", "ShiftRows", "MixColumns", "AddRoundKey"])

    print("\n" + "="*85)
    print(f"{'FINAL ROUND (10)':^85}")
    print("="*85)
    st_start = [row[:] for row in state]
    sub_bytes(state)
    st_sub = [row[:] for row in state]
    shift_rows(state)
    st_shift = [row[:] for row in state]
    add_round_key(state, round_keys[10])
    print_comparison([st_start, st_sub, st_shift, round_keys[10], state], 
                     ["Start", "SubBytes", "ShiftRows", "Key 10", "Result"])

    ciphertext = matrix_to_text(state)
    print(f"\nFINAL CIPHERTEXT: {' '.join(f'{b:02x}' for b in ciphertext).upper()}")

# =========================
# RUN DATA
# =========================
plaintext = [0x41, 0x59, 0x4F, 0x20, 0x42, 0x45, 0x4C, 0x41, 0x4A, 0x41, 0x52, 0x20, 0x41, 0x45, 0x53, 0x21]
key = [0x4B, 0x55, 0x4E, 0x43, 0x49, 0x20, 0x52, 0x41, 0x48, 0x41, 0x53, 0x49, 0x41, 0x21, 0x21, 0x21]

aes_encrypt(plaintext, key)