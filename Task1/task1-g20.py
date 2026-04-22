import random
import math
from sympy import nextprime

#Read function that lets you open and read files to use as input
def openfile(filename):
    with open(filename, encoding="utf-8") as f: # file is opened using a file object 'f' in utf-8 encoding 
        text = f.read() # contains the text
        letters = [char for char in text]# stores characters of each word in the text
        Unicode = [ord(char) for char in text] # characters are converted to Unicode (ASCII) values
        
    # ASCII values are converted to binary and stored in binary_values array
    #----------------------------------------------
        #print("Converting to binary")
        binary_values = []

        # raw binaries (no padding yet)
        for i in Unicode:
            binary_values.append(bin(i)[2:])

        max_bits = max(len(b) for b in binary_values) # determine global maximum bit-length
        binary_values = [b.zfill(max_bits) for b in binary_values] # pad all binary strings to same length
    #----------------------------------------------         
    return text, letters, Unicode, binary_values    #return the text, characters and Unicode and binary values

def private_keys(n):
    if n == 0: # if there are no values present in the array end the process
        print("The file is empty — no processing done.")
    else:
        #e - initialization
        e = [random.randint(0,255)] # one random integer is added to e upon initialization
        best = e[-1] # initialize best as the value that is the sum of all the other values
        for i in range(n-1): #for each character in n
            e.append(random.randint(0,255)) # add a new character
            current = e[-1] # take the last value of e and set it as the current value
            while(best >= current): # while the current value is less than the best add the current value with a random integer
                current += random.randint(0,20)
            best += current # when the best value is greater than the current then add the best value to current and append it to e[-1]
            e[-1] = current
        
        #q - initialization
        q = nextprime(2 * e[-1] + random.randint(1, 100)) 
        # q is initialized by 2*e[-1] + random to make it so that q is:
        # greater than 2 * e[-1]
        
    return e,q

def public_keys(n, q, e):
    #w - initialization
    w = 0
    while(math.gcd(q,w) != 1):
        w = random.randint(0,255) # w is a random positive integer that changes until the gcd between q and w is only 1
    
    #h - initialization
    h = [] # initialize h as an empty array
    for i in range(n): # for each character in our text encrypt it using the following equation
        result = (w * e[i]) % q #h[i] = (w * e[i]) mod q
        h.append(result)
    
    return w,h
    
def encryption(m, h):
    c_values = []
    for binary in m : # for each character in the binary version of our text
        #print("next Binary")
        c = 0 # initialize c as 0 
        for i, b in enumerate(binary): 
            c += h[i] * int(b) # each character is encrypted using the formula c = h1m1 + h2m2 + ..... + himi
            #print(c, "+=", h[i], "*", int(b)) for testing
            
        c_values.append(c) # append the result to the c_values
        #print("\n")
    return c_values

def decryption(cipher_values, e, q, w):
    w_inv = pow(w, -1, q) # get the inverse of our w values
    plaintext = "" # a variable to store our text
    for c in cipher_values: # for each cipher values
        c_prime = (c * w_inv) % q # decrypt our text by first applying our private key q using the formula cp = (c* w^-1) mod q
        bits = []
        for ei in reversed(e):
            if c_prime >= ei: # then for each value in the reversed version of e if cp is greater than e insert bit '1'
                bits.insert(0, '1')
                c_prime -= ei # value of cp is subtracted by ei
            else:
                bits.insert(0, '0') # else insert it with bit '0'
        plaintext += chr(int("".join(bits), 2)) # the resulting binary text is then converted to ASCII and finally back to char
    return plaintext
    
text, letters, asc , m = openfile("text.txt")

 
n = len(m[0]) #key-length must match the padded binary length

print("Letters:", letters, "\n")
print("ASCII Code:", asc, "\n")
print("Length:", n, "\n")
print("Binary:", m, "\n")

#private keys obtained
e,q = private_keys(n)
print("private keys:\n")
print("e:", e, "\n")
print("q:", q, "\n")

# public keys obtained
w,h = public_keys(n, q, e)
print("public key:\n")
print("h:", h, "\n")
print("w:", w, "\n")

# c is obtained from encryption
c = encryption(m, h)
print("c_values:", c)   
print("\n")
# plaintext is obtained from Decryption
plaintext = decryption(c, e, q, w)
print("Decrypted text:", plaintext, "\n")
