// --- Math Utility Functions for RSA (Using BigInt) ---

// Euclidean algorithm to find Greatest Common Divisor
function gcd(a, b) {
    a = BigInt(a);
    b = BigInt(b);
    while (b !== 0n) {
        let temp = b;
        b = a % b;
        a = temp;
    }
    return a;
}

// Extended Euclidean algorithm to find modular inverse
function extendedGcd(a, b) {
    a = BigInt(a);
    b = BigInt(b);
    if (a === 0n) {
        return { gcd: b, x: 0n, y: 1n };
    }
    let res = extendedGcd(b % a, a);
    let x1 = res.x;
    let y1 = res.y;
    
    let x = y1 - (b / a) * x1;
    let y = x1;
    
    return { gcd: res.gcd, x: x, y: y };
}

// Find modular inverse (d) such that (e * d) % phi = 1
function modInverse(e, phi) {
    e = BigInt(e);
    phi = BigInt(phi);
    let res = extendedGcd(e, phi);
    if (res.gcd !== 1n) {
        throw new Error("Inverse doesn't exist");
    }
    // Make sure result is positive
    let resX = res.x % phi;
    if (resX < 0n) {
        resX += phi;
    }
    return resX;
}

// Modular Exponentiation: (base^exponent) % modulus
function modPow(base, exp, mod) {
    base = BigInt(base);
    exp = BigInt(exp);
    mod = BigInt(mod);
    
    let result = 1n;
    base = base % mod;
    while (exp > 0n) {
        if (exp % 2n === 1n) {
            result = (result * base) % mod;
        }
        exp = exp / 2n;
        base = (base * base) % mod;
    }
    return result;
}

// --- Global State variables ---
let currentKeys = {
    p: null,
    q: null,
    n: null,
    phi: null,
    e: null,
    d: null
};

// --- DOM Elements ---
const elP = document.getElementById('primeP');
const elQ = document.getElementById('primeQ');
const btnGenerate = document.getElementById('btnGenerateKeys');

const outN = document.getElementById('outN');
const outPhi = document.getElementById('outPhi');
const outE = document.getElementById('outE');
const outD = document.getElementById('outD');
const outPubKey = document.getElementById('outPubKey');
const outPrivKey = document.getElementById('outPrivKey');

const elPlainText = document.getElementById('plainText');
const btnEncrypt = document.getElementById('btnEncrypt');
const elCipherText = document.getElementById('cipherText');

const btnSave = document.getElementById('btnSave');
const fileInput = document.getElementById('fileInput');

const btnDecrypt = document.getElementById('btnDecrypt');
const elDecryptedText = document.getElementById('decryptedText');
const foundP = document.getElementById('foundP');
const foundQ = document.getElementById('foundQ');

// --- Helper Functions ---
function isPrime(num) {
    num = BigInt(num);
    if (num <= 1n) return false;
    if (num <= 3n) return true;
    if (num % 2n === 0n || num % 3n === 0n) return false;
    for (let i = 5n; i * i <= num; i += 6n) {
        if (num % i === 0n || num % (i + 2n) === 0n) return false;
    }
    return true;
}

// Factorize n to find prime factors p and q
function factorize(n) {
    n = BigInt(n);
    if (n % 2n === 0n) return { p: 2n, q: n / 2n };
    for (let i = 3n; i * i <= n; i += 2n) {
        if (n % i === 0n) {
            return { p: i, q: n / i };
        }
    }
    throw new Error("Could not factorize n. It might be prime itself or too large to crack in browser.");
}

// --- Event Listeners ---

btnGenerate.addEventListener('click', () => {
    try {
        const pStr = elP.value.trim();
        const qStr = elQ.value.trim();
        
        if (!pStr || !qStr) {
            alert("Please enter both prime numbers p and q.");
            return;
        }
        
        let p = BigInt(pStr);
        let q = BigInt(qStr);
        
        if (!isPrime(p) || !isPrime(q)) {
            alert("Warning: One or both numbers might not be prime. The algorithm will proceed, but security/correctness is compromised.");
        }
        if (p === q) {
            alert("Please enter two distinct prime numbers.");
            return;
        }

        // Calculate parameters
        let n = p * q;
        let phi = (p - 1n) * (q - 1n);
        
        // Choose e (common choice is 65537, but we must ensure gcd(e, phi) = 1)
        let e = 65537n;
        if (e >= phi || gcd(e, phi) !== 1n) {
            e = 3n;
            while (gcd(e, phi) !== 1n) {
                e += 2n;
            }
        }
        
        let d = modInverse(e, phi);
        
        // Store globally
        currentKeys = { p, q, n, phi, e, d };
        
        // Update UI
        outN.textContent = n.toString();
        outPhi.textContent = phi.toString();
        outE.textContent = e.toString();
        outD.textContent = d.toString();
        
        outPubKey.textContent = `(${e.toString()}, ${n.toString()})`;
        outPrivKey.textContent = `(${d.toString()}, ${n.toString()})`;
        
        elDecryptedText.value = '';
        
    } catch (err) {
        alert("Error calculating keys: " + err.message);
    }
});

btnEncrypt.addEventListener('click', () => {
    if (!currentKeys.n || !currentKeys.e) {
        alert("Please generate or load keys first.");
        return;
    }
    
    const text = elPlainText.value;
    if (!text) {
        alert("Please enter text to encrypt.");
        return;
    }

    try {
        let encryptedArray = [];
        // Encrypt each character
        for (let i = 0; i < text.length; i++) {
            let m = BigInt(text.charCodeAt(i));
            if (m >= currentKeys.n) {
                alert(`Error: Character code ${m} is greater than or equal to n (${currentKeys.n}). Please choose larger prime numbers.`);
                return;
            }
            let c = modPow(m, currentKeys.e, currentKeys.n);
            encryptedArray.push(c.toString());
        }
        
        // Display as comma-separated values
        elCipherText.value = encryptedArray.join(',');
    } catch (err) {
        alert("Encryption error: " + err.message);
    }
});

btnSave.addEventListener('click', () => {
    const cipherText = elCipherText.value;
    if (!cipherText) {
        alert("There is no cipher text to save. Please encrypt some text first.");
        return;
    }
    if (!currentKeys.n || !currentKeys.e) {
        alert("Missing public key data.");
        return;
    }

    // Prepare JSON object
    const fileData = {
        publicKey: {
            e: currentKeys.e.toString(),
            n: currentKeys.n.toString()
        },
        cipher: cipherText.split(',')
    };

    const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(fileData, null, 2));
    const downloadAnchorNode = document.createElement('a');
    downloadAnchorNode.setAttribute("href", dataStr);
    downloadAnchorNode.setAttribute("download", "rsa_encrypted_data.json");
    document.body.appendChild(downloadAnchorNode);
    downloadAnchorNode.click();
    downloadAnchorNode.remove();
});

fileInput.addEventListener('change', (e) => {
    const file = e.target.files[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = (event) => {
        try {
            const data = JSON.parse(event.target.result);
            
            if (!data.publicKey || !data.publicKey.e || !data.publicKey.n || !data.cipher) {
                throw new Error("Invalid file format.");
            }

            // Update UI with loaded cipher
            elCipherText.value = data.cipher.join(',');
            
            // We loaded a public key, we don't necessarily have the private key, 
            // but we can update the active keys with the public portion.
            currentKeys.e = BigInt(data.publicKey.e);
            currentKeys.n = BigInt(data.publicKey.n);
            
            outE.textContent = currentKeys.e.toString();
            outN.textContent = currentKeys.n.toString();
            outPubKey.textContent = `(${currentKeys.e.toString()}, ${currentKeys.n.toString()})`;
            
            // Clear other fields to avoid confusion
            currentKeys.p = null; currentKeys.q = null; currentKeys.phi = null; currentKeys.d = null;
            elP.value = ''; elQ.value = '';
            outPhi.textContent = '-'; outD.textContent = '-'; outPrivKey.textContent = '-';
            
            alert("File loaded successfully! Note: Private key must be re-calculated using p and q to decrypt.");
        } catch (err) {
            alert("Error reading file: " + err.message);
        }
        // Reset file input
        fileInput.value = '';
    };
    reader.readAsText(file);
});

btnDecrypt.addEventListener('click', () => {
    const cipherTextStr = elCipherText.value;
    if (!cipherTextStr) {
        alert("Please encrypt or load a cipher text first.");
        return;
    }
    
    if (!currentKeys.n || !currentKeys.e) {
        alert("Public key (n, e) not found. Please load the file or calculate keys first.");
        return;
    }

    try {
        // 1. Mathematical Attack: Find p and q from n
        const factors = factorize(currentKeys.n);
        let p = factors.p;
        let q = factors.q;
        
        foundP.textContent = p.toString();
        foundQ.textContent = q.toString();

        // 2. Calculate phi and private key d
        let phi = (p - 1n) * (q - 1n);
        let d = modInverse(currentKeys.e, phi);
        
        currentKeys.d = d; // Store the cracked private key

        // 3. Decrypt the text using d
        const cipherArray = cipherTextStr.split(',');
        let decryptedText = "";
        
        for (let i = 0; i < cipherArray.length; i++) {
            let c = BigInt(cipherArray[i].trim());
            let m = modPow(c, currentKeys.d, currentKeys.n);
            decryptedText += String.fromCharCode(Number(m));
        }
        
        elDecryptedText.value = decryptedText;
    } catch (err) {
        alert("Decryption/Attack error: " + err.message);
    }
});
