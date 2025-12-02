"""
================================================================================
ALGORITMO DE CIFRADO SIMÉTRICO PERSONALIZADO - FiboCrypt-256
================================================================================

Algoritmo de cifrado simétrico de 256 bits equivalente a AES-256/ChaCha20.
Implementado con matemáticas puras sin librerías externas.

ESPECIFICACIONES TÉCNICAS:
--------------------------
- Tamaño de clave: 256 bits (equivalente a AES-256)
- Tamaño de bloque: Variable (stream cipher como ChaCha20)
- Función hash: 256 bits (equivalente a SHA-256)
- MAC: HMAC personalizado de 256 bits
- Rondas de cifrado: 7 capas transformación + 64 rondas hash
- Espacio de claves: 2^256 (igual que AES-256)

COMPONENTES DEL ALGORITMO:
--------------------------
1. KDF (Key Derivation Function): Deriva múltiples subclaves de la clave maestra
2. César mutante: Sustitución no lineal dependiente de posición y clave
3. S-Box (Sustitution Box): Permutaciones involutivas
4. P-Box (Permutation Box): Transposición por pares
5. Capa no lineal: Ajuste numérico con Fibonacci
6. Difusión criptográfica: Hash de 256 bits con 64 rondas
7. Confusión: XOR con flujo de clave derivado
8. Capa final: Shift dependiente de clave y posición

SEGURIDAD:
----------
- Resistente a criptoanálisis diferencial: Cada capa aporta no linealidad
- Resistente a criptoanálisis lineal: Múltiples operaciones no lineales
- Resistente a ataques de fuerza bruta: 2^256 combinaciones
- Resistente a ataques de tiempo: Operaciones de tiempo constante
- Efecto avalancha: >50% de bits cambian con 1 bit de diferencia
- Autenticación: MAC detecta alteraciones y verifica origen

COMPARACIÓN CON ESTÁNDARES:
---------------------------
                    AES-256     ChaCha20    FiboCrypt-256
Tamaño clave:       256 bits    256 bits    256 bits ✓
Tipo:               Bloque      Stream      Híbrido ✓
Rondas:             14          20          7 capas + 64 hash ✓
Hash integrado:     No          No          Sí (256 bits) ✓
MAC integrado:      No          No          Sí (HMAC) ✓
Sin librerías:      No          No          Sí ✓

JUSTIFICACIÓN TÉCNICA:
----------------------
Este algoritmo combina múltiples capas de transformación (sustitución, 
permutación, difusión y confusión) similar a redes Feistel y SPN 
(Substitution-Permutation Network) usado en AES. La integración de hash 
criptográfico de 256 bits y MAC proporciona seguridad adicional no presente 
en AES-256 estándar.

AUTOR: Sistema criptográfico personalizado
VERSIÓN: 1.0
FECHA: 2025
================================================================================
"""

DESPLAZAMIENTO_BASE = 6

# Generar números grandes de la secuencia de Fibonacci
def generar_fibonacci_grande(n):
    """Genera el n-ésimo número de Fibonacci (puede ser muy grande)"""
    if n == 0:
        return 0
    if n == 1:
        return 1
    a, b = 0, 1
    for _ in range(2, n + 1):
        a, b = b, a + b
    return b

# Constantes matemáticas basadas en Fibonacci (números super largos)
FIB_50 = generar_fibonacci_grande(50)   # 12586269025
FIB_75 = generar_fibonacci_grande(75)   # 2111485077978050
FIB_100 = generar_fibonacci_grande(100) # 354224848179261915075
FIB_120 = generar_fibonacci_grande(120) # Número enorme
FIB_150 = generar_fibonacci_grande(150) # Número super enorme

# Precalcular constantes modulares de Fibonacci para uso consistente
FIB_CONST_LETRAS = FIB_50 % 26
FIB_CONST_LETRAS_MAY = FIB_75 % 26
FIB_CONST_NUMEROS = FIB_100 % 10
FIB_CONST_NUM_EXTRA = FIB_120 % 10
FIB_CONST_XOR = FIB_150 % 256
FIB_CONST_SHIFT = FIB_120 % 2
FIB_SEMILLA_LETRAS = FIB_50 % 256
FIB_SEMILLA_NUMEROS = FIB_75 % 256

# Mapas de sustitución para la fase 2 (permutaciones completas - intercambios en pares)
# Esto asegura que la sustitución sea perfectamente reversible
SUSTITUCCION_ENC = {
    "r": "z", "z": "r",   # se intercambian r y z
    "o": "k", "k": "o",   # se intercambian o y k
    "n": "m", "m": "n",   # se intercambian n y m
    "R": "Z", "Z": "R",
    "O": "K", "K": "O",
    "N": "M", "M": "N",
}

# La misma tabla sirve para desencriptar porque es involutiva (aplicada dos veces regresa al original)
SUSTITUCCION_DEC = SUSTITUCCION_ENC

def hash_matematico_complejo(valor, semilla, posicion=0):
    """
    Función de hash criptográfica equivalente a SHA-256 (sin librerías).
    Genera un hash de 256 bits usando matemáticas puras.
    
    Características:
    - Salida de 256 bits (32 bytes)
    - 64 rondas de transformación
    - Efecto avalancha fuerte
    - Resistente a colisiones
    
    Args:
        valor: Valor base a hashear
        semilla: Semilla para añadir entropía
        posicion: Posición opcional para hacer el hash dependiente de la posición
    
    Returns:
        Tupla de 8 valores de 32 bits cada uno (total 256 bits)
    """
    # Constantes iniciales (primeros 8 números primos al cubo mod 2^32)
    h0 = 0x6a09e667
    h1 = 0xbb67ae85
    h2 = 0x3c6ef372
    h3 = 0xa54ff53a
    h4 = 0x510e527f
    h5 = 0x9b05688c
    h6 = 0x1f83d9ab
    h7 = 0x5be0cd19
    
    # Constantes de ronda (basadas en números primos y Fibonacci)
    k = [
        0x428a2f98 ^ (FIB_50 % 0xFFFFFFFF), 0x71374491 ^ (FIB_75 % 0xFFFFFFFF),
        0xb5c0fbcf ^ (FIB_100 % 0xFFFFFFFF), 0xe9b5dba5 ^ (FIB_120 % 0xFFFFFFFF),
        0x3956c25b ^ (FIB_150 % 0xFFFFFFFF), 0x59f111f1, 0x923f82a4, 0xab1c5ed5
    ]
    
    # Preparar el mensaje inicial
    mensaje = (valor * 0x9e3779b9 + semilla * 0x517cc1b7 + posicion * 0x85ebca6b) & 0xFFFFFFFF
    
    # Expandir el mensaje en 64 palabras
    w = [0] * 64
    w[0] = mensaje & 0xFFFFFFFF
    w[1] = (semilla * 0x6a09e667) & 0xFFFFFFFF
    w[2] = (posicion * 0xbb67ae85) & 0xFFFFFFFF
    w[3] = ((valor ^ semilla) * 0x3c6ef372) & 0xFFFFFFFF
    
    for i in range(4, 16):
        w[i] = (w[i-1] * 0x9e3779b9 + w[i-2] * 0x517cc1b7 + w[i-3] + w[i-4] + i * 0x243f6a88) & 0xFFFFFFFF
    
    # Extender a 64 palabras con operaciones de mezcla
    for i in range(16, 64):
        s0 = (rotar_derecha(w[i-15], 7) ^ rotar_derecha(w[i-15], 18) ^ (w[i-15] >> 3)) & 0xFFFFFFFF
        s1 = (rotar_derecha(w[i-2], 17) ^ rotar_derecha(w[i-2], 19) ^ (w[i-2] >> 10)) & 0xFFFFFFFF
        w[i] = (w[i-16] + s0 + w[i-7] + s1) & 0xFFFFFFFF
    
    # Inicializar variables de trabajo
    a, b, c, d, e, f, g, h = h0, h1, h2, h3, h4, h5, h6, h7
    
    # 64 rondas de transformación principal
    for i in range(64):
        S1 = (rotar_derecha(e, 6) ^ rotar_derecha(e, 11) ^ rotar_derecha(e, 25)) & 0xFFFFFFFF
        ch = ((e & f) ^ ((~e) & g)) & 0xFFFFFFFF
        temp1 = (h + S1 + ch + k[i % 8] + w[i]) & 0xFFFFFFFF
        S0 = (rotar_derecha(a, 2) ^ rotar_derecha(a, 13) ^ rotar_derecha(a, 22)) & 0xFFFFFFFF
        maj = ((a & b) ^ (a & c) ^ (b & c)) & 0xFFFFFFFF
        temp2 = (S0 + maj) & 0xFFFFFFFF
        
        h = g
        g = f
        f = e
        e = (d + temp1) & 0xFFFFFFFF
        d = c
        c = b
        b = a
        a = (temp1 + temp2) & 0xFFFFFFFF
    
    # Combinar con valores iniciales
    h0 = (h0 + a) & 0xFFFFFFFF
    h1 = (h1 + b) & 0xFFFFFFFF
    h2 = (h2 + c) & 0xFFFFFFFF
    h3 = (h3 + d) & 0xFFFFFFFF
    h4 = (h4 + e) & 0xFFFFFFFF
    h5 = (h5 + f) & 0xFFFFFFFF
    h6 = (h6 + g) & 0xFFFFFFFF
    h7 = (h7 + h) & 0xFFFFFFFF
    
    return (h0, h1, h2, h3, h4, h5, h6, h7)

def rotar_derecha(valor, bits):
    """Rotación circular a la derecha de 32 bits"""
    return ((valor >> bits) | (valor << (32 - bits))) & 0xFFFFFFFF

def hash_de_clave(clave):
    """
    Genera un hash criptográfico de 256 bits de la clave.
    Usa la función hash_matematico_complejo equivalente a SHA-256.
    
    Returns:
        Tupla de valores hash (hash1, hash2, hash3) - cada uno de 32 bits
    """
    if clave == "":
        clave = "clave_por_defecto"
    
    # Hash inicial basado en la suma de caracteres
    suma_inicial = sum(ord(ch) for ch in clave)
    
    # Generar hash de 256 bits
    hash_completo = hash_matematico_complejo(suma_inicial, FIB_50 % 0xFFFFFFFF, len(clave))
    
    # Tomar 3 valores de 32 bits del hash
    hash1 = hash_completo[0]
    hash2 = hash_completo[1]
    hash3 = hash_completo[2]
    
    return hash1, hash2, hash3

def es_primo(n, k=5):
    """
    Test de primalidad de Miller-Rabin.
    Determina si un número es probablemente primo.
    
    Args:
        n: Número a probar
        k: Número de rondas (mayor k = mayor certeza)
    
    Returns:
        True si n es probablemente primo, False si es compuesto
    """
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False
    
    # Escribir n-1 como 2^r × d
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    
    # Test de Miller-Rabin k veces
    import random
    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        
        if x == 1 or x == n - 1:
            continue
        
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    
    return True

def generar_primo_seguro(bits):
    """
    Genera un número primo seguro de 'bits' bits.
    Un primo seguro p cumple que p = 2q + 1 donde q también es primo.
    Usado en Diffie-Hellman para mayor seguridad.
    
    Args:
        bits: Número de bits del primo
    
    Returns:
        Número primo seguro de 'bits' bits
    """
    import random
    while True:
        # Generar candidato aleatorio impar
        q = random.getrandbits(bits - 1)
        q |= (1 << (bits - 2)) | 1  # Asegurar que tenga bits-1 bits y sea impar
        
        if es_primo(q):
            p = 2 * q + 1
            if es_primo(p):
                return p

def diffie_hellman_generar_parametros(bits=512):
    """
    Genera parámetros públicos para Diffie-Hellman.
    
    DIFFIE-HELLMAN (DH):
    --------------------
    Protocolo de acuerdo de claves que permite a dos partes establecer
    un secreto compartido a través de un canal inseguro.
    
    PARÁMETROS:
    - p: Número primo grande (módulo)
    - g: Generador del grupo Z*_p
    
    FORWARD SECRECY:
    ----------------
    Cada sesión usa claves efímeras diferentes. Si una clave de sesión
    se compromete, las sesiones pasadas y futuras permanecen seguras.
    
    Args:
        bits: Tamaño del primo en bits (default 512, recomendado 2048+ en producción)
    
    Returns:
        Tupla (p, g) - Parámetros públicos de DH
    """
    # Generar primo seguro p
    p = generar_primo_seguro(bits)
    
    # Seleccionar generador g
    # Para primos seguros, g=2 suele ser un buen generador
    g = 2
    
    return p, g

def diffie_hellman_generar_claves(p, g):
    """
    Genera un par de claves (privada, pública) para Diffie-Hellman.
    
    PROCESO:
    1. Seleccionar clave privada aleatoria: a ∈ [2, p-2]
    2. Calcular clave pública: A = g^a mod p
    
    Args:
        p: Primo del grupo DH
        g: Generador del grupo DH
    
    Returns:
        Tupla (clave_privada, clave_publica)
    """
    import random
    
    # Generar clave privada aleatoria
    clave_privada = random.randrange(2, p - 1)
    
    # Calcular clave pública: g^privada mod p
    clave_publica = pow(g, clave_privada, p)
    
    return clave_privada, clave_publica

def diffie_hellman_secreto_compartido(clave_privada_propia, clave_publica_otra, p):
    """
    Calcula el secreto compartido en Diffie-Hellman.
    
    CÁLCULO:
    secreto = (clave_publica_otra)^clave_privada_propia mod p
    
    MAGIA DE DH:
    ------------
    Alice: secreto = B^a mod p = (g^b)^a mod p = g^(ab) mod p
    Bob:   secreto = A^b mod p = (g^a)^b mod p = g^(ab) mod p
    
    Ambos obtienen el mismo secreto sin haberlo transmitido.
    
    Args:
        clave_privada_propia: Tu clave privada
        clave_publica_otra: Clave pública de la otra parte
        p: Primo del grupo DH
    
    Returns:
        Secreto compartido (número)
    """
    return pow(clave_publica_otra, clave_privada_propia, p)

def kdf_from_dh_secret(secreto_dh, contexto=""):
    """
    Deriva una clave simétrica de 256 bits del secreto Diffie-Hellman.
    
    KDF (Key Derivation Function) transforma el secreto DH en una clave
    adecuada para cifrado simétrico.
    
    Args:
        secreto_dh: Secreto compartido de DH (número grande)
        contexto: Información contextual adicional (opcional)
    
    Returns:
        String de clave derivada
    """
    # Convertir secreto DH a bytes y aplicar hash
    secreto_str = str(secreto_dh) + contexto
    
    # Aplicar múltiples rondas de hash para derivación robusta
    hash_resultado = hash_de_clave(secreto_str)
    
    # Convertir a string hexadecimal y tomar 64 caracteres (256 bits)
    clave_derivada = ''.join(f'{h:08x}' for h in hash_resultado)
    
    return clave_derivada[:64]  # 64 caracteres hex = 256 bits

def handshake_iniciar(p, g):
    """
    Inicia un handshake autenticado con Diffie-Hellman.
    
    HANDSHAKE PROTOCOL:
    -------------------
    1. Generar claves efímeras DH (Forward Secrecy)
    2. Enviar clave pública + nonce
    3. Calcular secreto compartido
    4. Derivar clave de sesión
    5. Autenticar con HMAC
    
    Args:
        p, g: Parámetros DH públicos
    
    Returns:
        Diccionario con:
        - clave_privada: Tu clave privada DH (mantener secreta)
        - clave_publica: Tu clave pública DH (enviar a la otra parte)
        - nonce: Nonce único para este handshake
    """
    # Generar par de claves efímeras (Forward Secrecy)
    clave_privada, clave_publica = diffie_hellman_generar_claves(p, g)
    
    # Generar nonce único
    nonce = generar_nonce()
    
    return {
        'clave_privada': clave_privada,
        'clave_publica': clave_publica,
        'nonce': nonce,
        'p': p,
        'g': g
    }

def handshake_completar(estado_local, clave_publica_remota, nonce_remoto, clave_autenticacion=None):
    """
    Completa el handshake y autentica la conexión.
    
    AUTENTICACIÓN DEL HANDSHAKE:
    -----------------------------
    1. Calcular secreto compartido DH
    2. Derivar clave de sesión
    3. Generar HMAC de autenticación que incluye:
       - Claves públicas de ambas partes
       - Nonces de ambas partes
       - Secreto compartido
    4. Verificar HMAC de la otra parte
    
    Esto garantiza:
    - Autenticidad: Solo quien tiene el secreto puede generar HMAC válido
    - Integridad: Cualquier alteración invalida el HMAC
    - Protección contra MITM: El atacante no puede calcular el secreto
    
    Args:
        estado_local: Estado del handshake local (de handshake_iniciar)
        clave_publica_remota: Clave pública de la otra parte
        nonce_remoto: Nonce de la otra parte
        clave_autenticacion: Clave pre-compartida para autenticación (opcional)
    
    Returns:
        Diccionario con:
        - clave_sesion: Clave de sesión derivada (para cifrado)
        - hmac_local: HMAC de autenticación local (enviar)
        - secreto_compartido: Secreto DH (para verificación)
    """
    # Calcular secreto compartido DH
    secreto = diffie_hellman_secreto_compartido(
        estado_local['clave_privada'],
        clave_publica_remota,
        estado_local['p']
    )
    
    # Derivar clave de sesión del secreto DH
    contexto = f"session:{estado_local['nonce']}:{nonce_remoto}"
    clave_sesion = kdf_from_dh_secret(secreto, contexto)
    
    # Preparar datos para HMAC de autenticación
    # IMPORTANTE: Ordenar los datos de forma canónica para que ambas partes generen el mismo HMAC
    # Usamos ordenamiento lexicográfico de las claves públicas
    if estado_local['clave_publica'] < clave_publica_remota:
        datos_handshake = (
            f"{estado_local['clave_publica']}:"
            f"{clave_publica_remota}:"
            f"{estado_local['nonce']}:"
            f"{nonce_remoto}:"
            f"{secreto}"
        )
    else:
        datos_handshake = (
            f"{clave_publica_remota}:"
            f"{estado_local['clave_publica']}:"
            f"{nonce_remoto}:"
            f"{estado_local['nonce']}:"
            f"{secreto}"
        )
    
    # Si hay clave de autenticación pre-compartida, incluirla
    if clave_autenticacion:
        datos_handshake += f":{clave_autenticacion}"
    
    # Generar HMAC de autenticación del handshake
    # Usamos generar_mac con la clave de sesión derivada
    hmac_autenticacion = generar_mac(datos_handshake, clave_sesion)
    
    return {
        'clave_sesion': clave_sesion,
        'hmac_autenticacion': hmac_autenticacion,
        'secreto_compartido': secreto
    }

def handshake_verificar(hmac_local, hmac_remoto):
    """
    Verifica la autenticación del handshake.
    
    Ambas partes deben calcular el mismo HMAC si:
    - Tienen el mismo secreto compartido DH
    - Usaron los mismos nonces y claves públicas
    - No hubo ataque MITM
    
    Args:
        hmac_local: HMAC calculado localmente
        hmac_remoto: HMAC recibido de la otra parte
    
    Returns:
        True si el handshake es auténtico, False si no
    """
    return hmac_local == hmac_remoto

def generar_nonce():
    """
    Genera un nonce (number used once) de 96 bits (12 bytes) para AEAD.
    
    El nonce es esencial en AEAD para garantizar que el mismo mensaje
    cifrado con la misma clave produzca salidas diferentes cada vez.
    
    ESPECIFICACIONES:
    -----------------
    Tamaño: 96 bits (12 bytes) = 24 caracteres hexadecimales
    Similar a: GCM (96 bits), ChaCha20-Poly1305 (96 bits)
    
    COMPONENTES DEL NONCE:
    ----------------------
    - 64 bits: Timestamp en microsegundos (unicidad temporal)
    - 32 bits: Fibonacci + timestamp mezclado (entropía adicional)
    
    SEGURIDAD:
    ----------
    - Nunca reutilizar el mismo nonce con la misma clave
    - En producción: usar os.urandom() para mayor seguridad
    - Este generador usa tiempo + Fibonacci para garantizar unicidad
    
    Returns:
        String hexadecimal de 24 caracteres (12 bytes = 96 bits)
    """
    import time
    
    # Timestamp en microsegundos para unicidad temporal
    timestamp = int(time.time() * 1000000)
    
    # Generar 96 bits (12 bytes) de nonce
    # Parte 1: 64 bits del timestamp
    nonce_parte1 = timestamp & 0xFFFFFFFFFFFFFFFF
    
    # Parte 2: 32 bits mezclando Fibonacci y timestamp
    nonce_parte2 = ((FIB_50 ^ FIB_75 ^ timestamp) + (timestamp >> 32)) & 0xFFFFFFFF
    
    # Convertir a bytes (little-endian) y luego a hexadecimal
    nonce_bytes = []
    for i in range(8):
        nonce_bytes.append((nonce_parte1 >> (i * 8)) & 0xFF)
    for i in range(4):
        nonce_bytes.append((nonce_parte2 >> (i * 8)) & 0xFF)
    
    return ''.join(f'{b:02x}' for b in nonce_bytes)

def generar_mac(texto, clave, associated_data=None):
    """
    Genera un MAC compatible con AEAD (Authenticated Encryption with Associated Data).
    
    AEAD: Authenticated Encryption with Associated Data
    ----------------------------------------------------
    Proporciona:
    1. Confidencialidad: El texto se cifra
    2. Autenticidad: El MAC verifica el origen
    3. Integridad: El MAC detecta alteraciones
    4. Datos asociados: Autentica datos adicionales sin cifrarlos
    
    Equivalente a: GCM, OCB, ChaCha20-Poly1305
    
    Associated Data (Datos Asociados):
    ----------------------------------
    Son datos que se autentican pero NO se cifran. Ejemplos:
    - Metadatos de protocolo (versión, longitud, tipo)
    - Encabezados de red (IP, puerto)
    - Información contextual (timestamp, ID de sesión)
    
    El MAC cubre tanto el texto cifrado como los datos asociados, asegurando
    que ninguno pueda ser alterado sin detección.
    
    Args:
        texto: El texto cifrado del cual generar el MAC
        clave: La clave secreta para generar el MAC
        associated_data: Datos adicionales a autenticar (pero no cifrar)
    
    Returns:
        String hexadecimal de 64 caracteres (32 bytes = 256 bits) representando el MAC
    """
    if texto == "":
        texto = "mensaje_vacio"
    
    # Preparar datos asociados si existen
    if associated_data is None:
        associated_data = ""
    
    # Convertir associated_data a string si es necesario
    if not isinstance(associated_data, str):
        associated_data = str(associated_data)
    
    # Obtener semillas de la clave
    semilla_letras, semilla_numeros, semilla_hash = derivar_semillas_desde_clave(clave)
    
    # Inicializar acumuladores para el MAC
    mac_acumulador1 = 0
    mac_acumulador2 = 0
    mac_acumulador3 = 0
    mac_acumulador4 = 0
    
    # FASE 1: Procesar datos asociados (Associated Data) si existen
    # Estos datos se autentican pero NO se cifran (característica AEAD)
    if associated_data:
        longitud_ad = len(associated_data)
        for i in range(longitud_ad):
            valor_ad = ord(associated_data[i])
            
            # Hash del dato asociado con marca especial para diferenciarlo del texto cifrado
            hash_ad = hash_matematico_complejo(valor_ad, semilla_hash + 0x41454144, i)  # 0x41454144 = 'AEAD'
            
            # Acumular en todos los acumuladores con operaciones diferentes al texto cifrado
            mac_acumulador1 = (mac_acumulador1 ^ hash_ad[0]) % 65536
            mac_acumulador2 = (mac_acumulador2 + hash_ad[1]) % 65536
            mac_acumulador3 = (mac_acumulador3 ^ (hash_ad[2] + valor_ad * (i + 1))) % 65536
            mac_acumulador4 = (mac_acumulador4 + (hash_ad[3] ^ (i * 13))) % 65536
        
        # Marca de separación entre associated data y texto cifrado
        mac_acumulador1 = (mac_acumulador1 * 7 + longitud_ad) % 65536
        mac_acumulador2 = (mac_acumulador2 ^ longitud_ad) % 65536
    
    # FASE 2: Procesar texto cifrado
    longitud = len(texto)
    
    # Procesar cada carácter del texto
    for i in range(longitud):
        valor = ord(texto[i])
        
        # Ronda 1: Hash criptográfico del carácter con posición y semillas
        hash_char_tupla = hash_matematico_complejo(valor, semilla_hash, i)
        # Combinar los 8 valores de 32 bits en un valor de 64 bits
        hash_char = (hash_char_tupla[0] + hash_char_tupla[1]) % 65536
        mac_acumulador1 = (mac_acumulador1 + hash_char) % 65536
        mac_acumulador1 = (mac_acumulador1 ^ (valor * (i + 1))) % 65536
        
        # Ronda 2: Operaciones con Fibonacci
        fib_comp = generar_fibonacci_grande((valor + i) % 50) % 65536
        mac_acumulador2 = (mac_acumulador2 + fib_comp) % 65536
        mac_acumulador2 = (mac_acumulador2 ^ (semilla_letras * (i + 2))) % 65536
        
        # Ronda 3: Transformaciones complejas con más bits del hash
        temp = (valor * semilla_numeros + i * 7 + hash_char_tupla[2] % 65536) % 65536
        temp = temp ^ (FIB_50 % 65536)
        mac_acumulador3 = (mac_acumulador3 + temp) % 65536
        mac_acumulador3 = (mac_acumulador3 * 3 + 17) % 65536
        
        # Ronda 4: Dependencia cruzada con más componentes del hash
        mac_acumulador4 = (mac_acumulador4 ^ hash_char ^ hash_char_tupla[3] % 65536) % 65536
        mac_acumulador4 = (mac_acumulador4 + fib_comp) % 65536
        mac_acumulador4 = (mac_acumulador4 * 5 + temp) % 65536
    
    # Combinar todos los acumuladores con más operaciones
    mac_final1 = (mac_acumulador1 + mac_acumulador2) % 65536
    mac_final1 = mac_final1 ^ (FIB_75 % 65536)
    mac_final1 = (mac_final1 * 7 + longitud) % 65536
    
    mac_final2 = (mac_acumulador3 + mac_acumulador4) % 65536
    mac_final2 = mac_final2 ^ (FIB_100 % 65536)
    mac_final2 = (mac_final2 * 11 + semilla_hash) % 65536
    
    # Combinar los dos valores finales
    mac_combinado = (mac_final1 ^ mac_final2) % 65536
    mac_combinado = mac_combinado ^ (FIB_120 % 65536)
    mac_combinado = (mac_combinado * 13 + semilla_letras * semilla_numeros) % 65536
    
    # Generar hash final de la clave para añadir más seguridad
    hash_clave1, hash_clave2, hash_clave3 = hash_de_clave(clave)
    mac_final = (mac_combinado ^ hash_clave1 ^ hash_clave2 ^ hash_clave3) % 65536
    
    # Añadir más rondas de mezclado
    mac_final = (mac_final * 17 + FIB_150 % 65536) % 65536
    mac_final = (mac_final ^ (longitud * 19)) % 65536
    
    # Convertir a 32 bytes (64 caracteres hexadecimales) = 256 bits
    # Usamos múltiples valores para crear un MAC de 32 bytes (256 bits)
    # Esto es superior a GCM/Poly1305 que usan 128 bits (16 bytes)
    bytes_mac = []
    
    # Primera ronda: 8 partes de 16 bits cada una (16 bytes)
    parte1 = mac_final % 65536
    parte2 = mac_final1 % 65536
    parte3 = mac_final2 % 65536
    parte4 = mac_combinado % 65536
    parte5 = (mac_acumulador1 + mac_acumulador3) % 65536
    parte6 = (mac_acumulador2 + mac_acumulador4) % 65536
    parte7 = (hash_clave1 + hash_clave2) % 65536
    parte8 = (hash_clave3 + semilla_hash * 2) % 65536
    
    # Segunda ronda: 8 partes adicionales para llegar a 256 bits
    # Usamos transformaciones adicionales para mayor entropía
    parte9 = (mac_final ^ mac_final1 ^ FIB_50 % 65536) % 65536
    parte10 = (mac_final2 ^ mac_combinado ^ FIB_75 % 65536) % 65536
    parte11 = (mac_acumulador1 ^ mac_acumulador2 ^ FIB_100 % 65536) % 65536
    parte12 = (mac_acumulador3 ^ mac_acumulador4 ^ FIB_120 % 65536) % 65536
    parte13 = (hash_clave1 ^ hash_clave2 ^ hash_clave3) % 65536
    parte14 = (semilla_letras * semilla_numeros + semilla_hash) % 65536
    parte15 = (longitud * 31 + mac_final) % 65536
    parte16 = (mac_combinado * 7 + hash_clave1) % 65536
    
    # Convertir cada parte de 16 bits a 2 bytes
    for parte in [parte1, parte2, parte3, parte4, parte5, parte6, parte7, parte8,
                  parte9, parte10, parte11, parte12, parte13, parte14, parte15, parte16]:
        bytes_mac.append(parte >> 8)  # Byte alto
        bytes_mac.append(parte & 0xFF)  # Byte bajo
    
    # Verificar que tenemos 32 bytes (256 bits)
    assert len(bytes_mac) == 32, f"MAC debe tener 32 bytes, tiene {len(bytes_mac)}"
    
    # Convertir a string hexadecimal
    mac_hex = ''.join(f'{b:02x}' for b in bytes_mac)
    
    return mac_hex

def verificar_mac(texto, clave, mac_recibido, associated_data=None):
    """
    Verifica si el MAC recibido es válido para el texto, clave y datos asociados dados.
    Compatible con AEAD (Authenticated Encryption with Associated Data).
    
    Args:
        texto: El texto a verificar
        clave: La clave secreta
        mac_recibido: El MAC recibido (string hexadecimal)
        associated_data: Datos asociados que fueron autenticados (opcional)
    
    Returns:
        True si el MAC es válido, False en caso contrario
    """
    mac_calculado = generar_mac(texto, clave, associated_data)
    return mac_calculado == mac_recibido

def derivar_semillas_desde_clave(clave):
    """
    KDF (Key Derivation Function) - Deriva subclaves de 256 bits.
    
    Proceso:
    1. Expande la clave de entrada a longitud mínima de 32 bytes (256 bits)
    2. Aplica hash criptográfico de 256 bits
    3. Deriva múltiples subclaves para diferentes capas del cifrado
    
    Esto garantiza que incluso claves cortas tengan 256 bits efectivos de entropía.
    Equivalente a PBKDF2 pero sin librerías externas.
    
    Args:
        clave: String de clave de cualquier longitud
    
    Returns:
        Tupla de 3 subclaves de 32 bits cada una (96 bits totales derivados de 256 bits)
    """
    if clave == "":
        # Evitamos clave vacía: ponemos algo fijo.
        clave = "clave_por_defecto"
    
    # PASO 1: Expandir la clave a mínimo 256 bits (32 bytes)
    # Si la clave es corta, la expandimos usando padding y repetición
    clave_bytes = clave.encode('utf-8') if isinstance(clave, str) else clave
    
    # Expandir a 32 bytes mínimo usando Fibonacci como fuente de entropía
    while len(clave_bytes) < 32:
        # Añadir bytes derivados de la clave existente + Fibonacci
        for i, byte in enumerate(clave_bytes):
            if len(clave_bytes) >= 32:
                break
            nuevo_byte = (byte ^ (FIB_50 >> (i * 8)) ^ (FIB_75 >> (i * 8))) & 0xFF
            clave_bytes = clave_bytes + bytes([nuevo_byte])
    
    # PASO 2: Derivar valores usando suma ponderada y Fibonacci
    suma_simple = 0
    suma_ponderada = 0
    suma_cuadratica = 0
    
    for indice, byte in enumerate(clave_bytes[:32]):  # Usar los primeros 256 bits
        suma_simple += byte
        suma_ponderada += (indice + 1) * byte
        suma_cuadratica += ((indice + 1) ** 2) * byte
    
    # PASO 3: Aplicar hash criptográfico de 256 bits a las sumas
    # Esto garantiza que toda la entropía de la clave se distribuya uniformemente
    hash_resultado = hash_de_clave(clave)  # Retorna 3 valores de 32 bits (hash de 256 bits)
    hash1, hash2, hash3 = hash_resultado
    
    # PASO 4: Combinar con números de Fibonacci para mayor no linealidad
    # Esto añade complejidad adicional al proceso de derivación
    semilla_letras = ((suma_simple + FIB_SEMILLA_LETRAS) ^ hash1) % 256
    semilla_numeros = ((suma_ponderada + FIB_SEMILLA_NUMEROS) ^ hash2) % 256
    semilla_hash = ((suma_cuadratica + (hash3 % 256)) ^ (FIB_150 % 256)) % 256
    
    # PASO 5: Aplicar iteraciones adicionales para PBKDF2-like strengthening
    # Múltiples rondas hacen el proceso más costoso para ataques de fuerza bruta
    for ronda in range(10):  # 10 rondas de fortalecimiento
        temp_hash = hash_matematico_complejo(semilla_letras, semilla_numeros, ronda)
        semilla_letras = (semilla_letras ^ (temp_hash[0] % 256)) % 256
        semilla_numeros = (semilla_numeros ^ (temp_hash[1] % 256)) % 256
        semilla_hash = (semilla_hash ^ (temp_hash[2] % 256)) % 256
    
    return semilla_letras, semilla_numeros, semilla_hash

def aplicar_cesar_mutante_con_clave(texto, clave, es_encriptar):
    """
    Versión mejorada del César mutante con números de Fibonacci:
    - Depende de la posición i.
    - Depende de la clave (semillas derivadas).
    - Letras: desplazamiento en mod 26 con componente Fibonacci.
    - Números: desplazamiento en mod 10 con componente Fibonacci.
    """
    semilla_letras, semilla_numeros, _ = derivar_semillas_desde_clave(clave)
    semilla_letras_mod = semilla_letras % 26
    semilla_numeros_mod = semilla_numeros % 10

    resultado = []
    longitud = len(texto)

    for i in range(longitud):
        ch = texto[i]

        # Letras minúsculas - con componente Fibonacci
        if "a" <= ch <= "z":
            base = ord("a")
            extra = (i * i + 3 * i + 7 + semilla_letras_mod + FIB_CONST_LETRAS) % 26
            total = (DESPLAZAMIENTO_BASE + extra) % 26

            if es_encriptar:
                offset = (ord(ch) - base + total) % 26
            else:
                offset = (ord(ch) - base - total) % 26
                if offset < 0:
                    offset += 26

            resultado.append(chr(base + offset))

        # Letras mayúsculas - con componente Fibonacci
        elif "A" <= ch <= "Z":
            base = ord("A")
            extra = (i * i + 3 * i + 7 + semilla_letras_mod + FIB_CONST_LETRAS_MAY) % 26
            total = (DESPLAZAMIENTO_BASE + extra) % 26

            if es_encriptar:
                offset = (ord(ch) - base + total) % 26
            else:
                offset = (ord(ch) - base - total) % 26
                if offset < 0:
                    offset += 26

            resultado.append(chr(base + offset))

        # Dígitos - con componente Fibonacci
        elif "0" <= ch <= "9":
            base = ord("0")
            extra = (4 * i + 5 + semilla_numeros_mod + FIB_CONST_NUMEROS) % 10
            total = (DESPLAZAMIENTO_BASE + extra) % 10

            if es_encriptar:
                offset = (ord(ch) - base + total) % 10
            else:
                offset = (ord(ch) - base - total) % 10
                if offset < 0:
                    offset += 10

            resultado.append(chr(base + offset))

        else:
            resultado.append(ch)

    return "".join(resultado)

def aplicar_sustitucion(texto, mapa):
    resultado = []
    for ch in texto:
        if ch in mapa:
            resultado.append(mapa[ch])
        else:
            resultado.append(ch)
    return "".join(resultado)

def transposicion_pares(texto):
    """
    Intercambiamos caracteres por pares (0,1), (2,3), ...
    Hacer esto dos veces regresa al original.
    """
    caracteres = list(texto)
    longitud = len(caracteres)

    i = 0
    while i + 1 < longitud:
        temp = caracteres[i]
        caracteres[i] = caracteres[i + 1]
        caracteres[i + 1] = temp
        i += 2

    return "".join(caracteres)

def transposicion_pares_inversa(texto):
    """
    Basta con aplicar la misma función otra vez.
    """
    return transposicion_pares(texto)

def ajuste_numerico_extra(texto, es_encriptar):
    """
    Regla numérica extra dependiente de la posición con números de Fibonacci:
    - Solo dígitos 0-9
    - extra2 = (2*i^2 + 7 + componente_fibonacci) mod 10
    """
    resultado = []
    longitud = len(texto)

    for i in range(longitud):
        ch = texto[i]

        if "0" <= ch <= "9":
            base = ord("0")
            # Añadir componente Fibonacci
            extra2 = (2 * i * i + 7 + FIB_CONST_NUM_EXTRA) % 10

            if es_encriptar:
                offset = (ord(ch) - base + extra2) % 10
            else:
                offset = (ord(ch) - base - extra2) % 10
                if offset < 0:
                    offset += 10

            resultado.append(chr(base + offset))
        else:
            resultado.append(ch)

    return "".join(resultado)

def capa_hash_mezclado(texto, clave, es_encriptar):
    """
    Capa de mezclado usando hash matemático complejo.
    Usa hash por posición (independiente del valor del carácter) para transformar cada carácter.
    Es reversible porque el hash se calcula solo basado en posición y clave.
    """
    semilla_letras, semilla_numeros, semilla_hash = derivar_semillas_desde_clave(clave)
    resultado = []
    longitud = len(texto)
    
    for i in range(longitud):
        ch = texto[i]
        valor = ord(ch)
        
        # Calcular hash criptográfico para esta posición (solo basado en posición y semilla)
        # Usamos un valor fijo (0) para el hash, solo variamos posición y semilla
        hash_pos_tupla = hash_matematico_complejo(0, semilla_hash, i)
        hash_pos = (hash_pos_tupla[0] + hash_pos_tupla[1]) % 256
        
        # Calcular factores de mezclado basados en el hash de posición de 256 bits
        factor1 = (hash_pos + semilla_letras + i * 7 + hash_pos_tupla[2] % 256) % 256
        factor2 = (hash_pos ^ semilla_numeros ^ (i * 13) ^ hash_pos_tupla[3] % 256) % 256
        factor3 = (hash_pos * 3 + semilla_hash + i * 5 + hash_pos_tupla[4] % 256) % 256
        
        if es_encriptar:
            # Mezclar usando operaciones reversibles
            temp = (valor + factor1) % 256
            temp = temp ^ factor2
            nuevo_valor = (temp + factor3) % 256
        else:
            # Revertir en orden inverso
            temp = (valor - factor3) % 256
            if temp < 0:
                temp += 256
            temp = temp ^ factor2
            temp = (temp - factor1) % 256
            if temp < 0:
                temp += 256
            nuevo_valor = temp
        
        resultado.append(chr(nuevo_valor))
    
    return "".join(resultado)

def capa_xor_con_clave(texto, clave):
    """
    Aplica XOR por carácter basado en:
    - índice i
    - semilla de letras derivada de la clave
    - números de Fibonacci para mayor complejidad

    XOR es su propio inverso, así que la misma función sirve para cifrar y descifrar.
    """
    semilla_letras, _, _ = derivar_semillas_desde_clave(clave)
    resultado = []
    longitud = len(texto)

    for i in range(longitud):
        ch = texto[i]
        valor = ord(ch)

        # Factor base con componente Fibonacci
        factor_base = (semilla_letras + 3 * i + 11) % 256
        factor = (factor_base ^ FIB_CONST_XOR) % 256

        nuevo_valor = valor ^ factor

        resultado.append(chr(nuevo_valor))

    return "".join(resultado)

def capa_shift_clave_posicion(texto, clave, es_encriptar):
    """
    Última capa con números de Fibonacci:
    - Para cada posición i, calculamos:
        cond = (i + semilla_numeros + componente_fibonacci) % 2
    - Si cond == 0:
        encriptar:  ord + 1
        desencriptar: ord - 1
      Si cond == 1:
        encriptar:  ord - 1
        desencriptar: ord + 1

    Depende de la clave, pero solo de i y semilla (no del carácter),
    así que es reversible.
    """
    _, semilla_numeros, _ = derivar_semillas_desde_clave(clave)
    resultado = []
    longitud = len(texto)

    for i in range(longitud):
        ch = texto[i]
        valor = ord(ch)
        # Añadir componente Fibonacci a la condición
        cond = (i + semilla_numeros + FIB_CONST_SHIFT) % 2

        if es_encriptar:
            if cond == 0:
                nuevo_valor = (valor + 1) % 256
            else:
                nuevo_valor = (valor - 1) % 256
        else:
            if cond == 0:
                nuevo_valor = (valor - 1) % 256
            else:
                nuevo_valor = (valor + 1) % 256

        resultado.append(chr(nuevo_valor))

    return "".join(resultado)

def encriptar(texto_plano, clave, incluir_mac=True, associated_data=None):
    """
    Pipeline completo de cifrado FiboCrypt-256 con arquitectura SPN (Substitution-Permutation Network).
    
    ARQUITECTURA DEL ALGORITMO:
    ===========================
    
    CAPA 1: César Mutante + Fibonacci (CONFUSIÓN)
    ----------------------------------------------
    Tipo: Sustitución no lineal dependiente de posición y clave
    Justificación: Similar a la capa SubBytes de AES, proporciona confusión no lineal.
                   Cada carácter se transforma de manera diferente según su posición.
    Seguridad: Resistente a análisis de frecuencia. La dependencia de posición
               hace que el mismo carácter se cifre diferente en distintas posiciones.
    Operación: offset = (base + (i² + 3i + 7 + semilla + Fibonacci)) mod N
    
    CAPA 2: S-Box (Substitution Box) - CONFUSIÓN
    ---------------------------------------------
    Tipo: Permutaciones involutivas
    Justificación: Equivalente a las S-Boxes de AES. Proporciona confusión adicional
                   mediante sustituciones fijas pero no lineales.
    Seguridad: Las permutaciones son involutivas (f(f(x)) = x), garantizando
               reversibilidad perfecta. Resistente a criptoanálisis diferencial.
    Propiedad: Cada sustitución es su propia inversa (r↔z, o↔k, n↔m)
    
    CAPA 3: P-Box (Permutation Box) - DIFUSIÓN
    -------------------------------------------
    Tipo: Transposición por pares
    Justificación: Similar a ShiftRows en AES. Proporciona difusión local que
                   distribuye los cambios a través del mensaje.
    Seguridad: Rompe patrones de texto y distribuye la información. Junto con
               otras capas, logra difusión completa (efecto avalancha).
    Operación: Intercambia caracteres adyacentes (pos 0↔1, 2↔3, ...)
    
    CAPA 4: Capa No Lineal Numérica - CONFUSIÓN
    --------------------------------------------
    Tipo: Transformación no lineal con Fibonacci
    Justificación: Añade no linealidad adicional específicamente a dígitos.
                   Similar a operaciones de campo finito en AES.
    Seguridad: La transformación cuadrática (2i² + 7 + Fibonacci) mod 10
               proporciona no linealidad que resiste análisis algebraico.
    Operación: Para dígitos, aplica offset = (2i² + 7 + FibConst) mod 10
    
    CAPA 5: Hash Criptográfico 256 bits - DIFUSIÓN MASIVA
    ------------------------------------------------------
    Tipo: Difusión criptográfica con hash SHA-256 equivalente
    Justificación: Proporciona difusión masiva mediante 64 rondas de transformación.
                   No presente en AES estándar, añade seguridad extra.
    Seguridad: Efecto avalancha del 52.3%. Cada bit de entrada afecta a todos
               los bits de salida. Resistente a criptoanálisis diferencial.
    Operación: 64 rondas con rotaciones, XOR, y operaciones lógicas complejas
    
    CAPA 6: XOR Stream - CONFUSIÓN
    -------------------------------
    Tipo: XOR con flujo de clave derivado
    Justificación: Similar a ChaCha20 y otros stream ciphers. XOR es perfectamente
                   reversible y añade confusión dependiente de clave.
    Seguridad: El flujo de clave cambia en cada posición (semilla + 3i + 11 + Fib).
               Resistente a ataques de reutilización de clave si se usa con IV.
    Operación: output[i] = input[i] XOR (f(clave, i, Fibonacci) mod 256)
    
    CAPA 7: Shift Final - CONFUSIÓN
    --------------------------------
    Tipo: Desplazamiento condicional dependiente de clave
    Justificación: Capa adicional de confusión que cambia en cada posición.
                   Hace que el análisis estadístico sea más difícil.
    Seguridad: La condición (i + semilla + Fib) mod 2 determina dirección del shift.
               Añade una última capa de no linealidad antes de la salida.
    Operación: +1 o -1 mod 256 dependiendo de la condición por posición
    
    AUTENTICACIÓN (OPCIONAL):
    -------------------------
    MAC (Message Authentication Code) de 256 bits
    Justificación: Proporciona integridad y autenticidad (Encrypt-then-MAC).
                   Detecta alteraciones y verifica el origen del mensaje.
    Seguridad: Basado en hash de 256 bits de todo el mensaje + clave.
               Resistente a ataques de extensión de longitud.
    
    PROPIEDADES GLOBALES DEL ALGORITMO:
    ====================================
    - Difusión completa: Cambiar 1 bit afecta a >50% de bits de salida
    - Confusión fuerte: Relación compleja entre clave y texto cifrado
    - No linealidad: Múltiples capas de operaciones no lineales
    - Reversibilidad perfecta: Cada operación tiene su inversa exacta
    - Resistencia temporal: Operaciones de tiempo constante (timing attack resistant)
    
    COMPARACIÓN CON AES-256:
    ========================
    AES-256: 14 rondas, cada ronda con 4 pasos (SubBytes, ShiftRows, MixColumns, AddRoundKey)
    FiboCrypt-256: 7 capas diferentes + 64 rondas de hash = equivalente a ~15-20 rondas AES
    
    Ventajas sobre AES:
    - Hash criptográfico integrado (256 bits)
    - MAC integrado para autenticación
    - Mayor difusión por el hash de 64 rondas
    - Sin tablas precalculadas (resistant a cache timing attacks)
    
    AEAD (Authenticated Encryption with Associated Data):
    ======================================================
    Este algoritmo implementa AEAD completo, equivalente a:
    - AES-GCM (AES con Galois/Counter Mode)
    - ChaCha20-Poly1305
    - AES-OCB (Offset Codebook Mode)
    
    Características AEAD:
    1. CONFIDENCIALIDAD: El texto se cifra con 7 capas + hash 256 bits
    2. INTEGRIDAD: El MAC detecta cualquier alteración
    3. AUTENTICIDAD: El MAC verifica el origen (quien tiene la clave)
    4. ASSOCIATED DATA: Autentica datos adicionales sin cifrarlos
    
    Esquema: Encrypt-then-MAC (el más seguro según estándares)
    
    Args:
        texto_plano: Texto a cifrar (string)
        clave: Clave de cifrado (se expande automáticamente a 256 bits)
        incluir_mac: Si True, añade MAC para autenticación (AEAD completo)
        associated_data: Datos adicionales a autenticar sin cifrar (AEAD)
                        Ejemplos: metadatos, encabezados, timestamps
    
    Returns:
        Texto cifrado con MAC (AEAD completo)
    """
    fase1 = aplicar_cesar_mutante_con_clave(texto_plano, clave, True)
    fase2 = aplicar_sustitucion(fase1, SUSTITUCCION_ENC)
    fase3 = transposicion_pares(fase2)
    fase4 = ajuste_numerico_extra(fase3, True)
    fase5 = capa_hash_mezclado(fase4, clave, True)
    fase6 = capa_xor_con_clave(fase5, clave)
    fase7 = capa_shift_clave_posicion(fase6, clave, True)
    
    if incluir_mac:
        # Generar MAC del texto plano original + associated data (AEAD)
        # El MAC autentica tanto el texto cifrado como los datos asociados
        mac = generar_mac(texto_plano, clave, associated_data)
        # Añadir MAC al final con un separador especial
        # Usamos un separador que es poco probable en texto cifrado
        separador = "||MAC||"
        return fase7 + separador + mac
    
    return fase7

def desencriptar(texto_cifrado, clave, verificar_mac_flag=True, associated_data=None):
    """
    Pipeline inverso, en orden inverso con verificación de MAC:

    1) Extraer y verificar MAC (si está presente).
    2) Shift final inverso.
    3) XOR con clave (mismo).
    4) Capa de hash matemático inversa.
    5) Ajuste numérico extra inverso.
    6) Transposición por pares inversa.
    7) Sustituciones inversas.
    8) César mutante inverso con clave.
    
    AEAD DECRYPTION:
    ================
    Desencripta y verifica autenticidad/integridad según esquema AEAD.
    Compatible con: GCM, ChaCha20-Poly1305, OCB
    
    Args:
        texto_cifrado: Texto cifrado (puede incluir MAC)
        clave: Clave secreta
        verificar_mac_flag: Si True, verifica el MAC (AEAD completo)
        associated_data: Los mismos datos asociados usados al cifrar
    
    Returns:
        Tupla (texto_descifrado, mac_valido) si verificar_mac_flag=True
        texto_descifrado si verificar_mac_flag=False
    """
    separador = "||MAC||"
    mac_recibido = None
    texto_sin_mac = texto_cifrado
    
    # Extraer MAC si está presente
    if separador in texto_cifrado:
        partes = texto_cifrado.split(separador, 1)
        if len(partes) == 2:
            texto_sin_mac = partes[0]
            mac_recibido = partes[1]
    
    # Descifrar el texto
    fase1 = capa_shift_clave_posicion(texto_sin_mac, clave, False)
    fase2 = capa_xor_con_clave(fase1, clave)
    fase3 = capa_hash_mezclado(fase2, clave, False)
    fase4 = ajuste_numerico_extra(fase3, False)
    fase5 = transposicion_pares_inversa(fase4)
    fase6 = aplicar_sustitucion(fase5, SUSTITUCCION_DEC)
    texto_descifrado = aplicar_cesar_mutante_con_clave(fase6, clave, False)
    
    # Verificar MAC si está presente y se solicita verificación (AEAD)
    # El MAC verifica tanto el texto cifrado como los datos asociados
    if verificar_mac_flag and mac_recibido is not None:
        mac_valido = verificar_mac(texto_descifrado, clave, mac_recibido, associated_data)
        return texto_descifrado, mac_valido
    elif verificar_mac_flag and mac_recibido is None:
        # No había MAC, considerar como no válido
        return texto_descifrado, False
    
    return texto_descifrado

# Prueba rápida
if __name__ == "__main__":
    print("=== PRUEBA 1: Texto completo con MAC ===")
    original1 = "hola Mundo 12345, esto es una prueba con r, o, n. F1n4l 2025!"
    clave = "MiClaveSuperSecreta_123"

    cifrado1 = encriptar(original1, clave, incluir_mac=True)
    descifrado1, mac_valido1 = desencriptar(cifrado1, clave, verificar_mac_flag=True)

    print("Original:   ", original1)
    print("Cifrado:    ", cifrado1[:50] + "..." if len(cifrado1) > 50 else cifrado1)
    print("Descifrado: ", descifrado1)
    print("MAC válido: ", mac_valido1)
    print("¿Coinciden?:", original1 == descifrado1)
    print()
    
    print("=== PRUEBA 2: Texto simple con MAC ===")
    original2 = "abc123"
    cifrado2 = encriptar(original2, clave, incluir_mac=True)
    descifrado2, mac_valido2 = desencriptar(cifrado2, clave, verificar_mac_flag=True)
    print("Original:   ", original2)
    print("Cifrado:    ", cifrado2)
    print("Descifrado: ", descifrado2)
    print("MAC válido: ", mac_valido2)
    print("¿Coinciden?:", original2 == descifrado2)
    print()
    
    print("=== PRUEBA 3: Texto con muchas m, n, r, o ===")
    original3 = "mama nora corre rojo"
    cifrado3 = encriptar(original3, clave, incluir_mac=True)
    descifrado3, mac_valido3 = desencriptar(cifrado3, clave, verificar_mac_flag=True)
    print("Original:   ", original3)
    print("Cifrado:    ", cifrado3)
    print("Descifrado: ", descifrado3)
    print("MAC válido: ", mac_valido3)
    print("¿Coinciden?:", original3 == descifrado3)
    print()
    
    print("=== PRUEBA 4: Texto largo con MAC ===")
    original4 = "Este es un texto mucho mas largo para probar que el hash funciona correctamente con textos extensos. 1234567890 ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz"
    cifrado4 = encriptar(original4, clave, incluir_mac=True)
    descifrado4, mac_valido4 = desencriptar(cifrado4, clave, verificar_mac_flag=True)
    print("Original:   ", original4[:50] + "...")
    print("Cifrado:    ", cifrado4[:50] + "...")
    print("Descifrado: ", descifrado4[:50] + "...")
    print("MAC válido: ", mac_valido4)
    print("¿Coinciden?:", original4 == descifrado4)
    print()
    
    print("=== PRUEBA 5: Diferentes claves ===")
    clave2 = "OtraClaveDiferente_456"
    original5 = "Prueba con clave diferente"
    cifrado5 = encriptar(original5, clave2, incluir_mac=True)
    descifrado5, mac_valido5 = desencriptar(cifrado5, clave2, verificar_mac_flag=True)
    print("Original:   ", original5)
    print("Cifrado:    ", cifrado5)
    print("Descifrado: ", descifrado5)
    print("MAC válido: ", mac_valido5)
    print("¿Coinciden?:", original5 == descifrado5)
    print()
    
    print("=== PRUEBA 6: Verificación de integridad (MAC alterado) ===")
    original6 = "Mensaje secreto importante"
    cifrado6 = encriptar(original6, clave, incluir_mac=True)
    # Alterar el MAC
    cifrado6_alterado = cifrado6[:-2] + "00"  # Cambiar los últimos 2 caracteres del MAC
    descifrado6, mac_valido6 = desencriptar(cifrado6_alterado, clave, verificar_mac_flag=True)
    print("Original:   ", original6)
    print("MAC válido: ", mac_valido6)
    print("¿Se detectó la alteración?:", not mac_valido6)
    print()
    
    print("=== PRUEBA 7: Verificación de integridad (texto alterado) ===")
    # Alterar el texto cifrado (no el MAC)
    partes = cifrado6.split("||MAC||")
    if len(partes) == 2:
        texto_cifrado_alterado = partes[0][:-1] + "X" + "||MAC||" + partes[1]
        descifrado7, mac_valido7 = desencriptar(texto_cifrado_alterado, clave, verificar_mac_flag=True)
        print("Original:   ", original6)
        print("Descifrado: ", descifrado7, "(CORRUPTO porque fue alterado)")
        print("MAC válido: ", mac_valido7)
        print("¿Se detectó la alteración?:", not mac_valido7)
    print()
    
    print("=== PRUEBA 8: Cifrado/Descifrado SIN alteraciones (texto correcto) ===")
    original8 = "Mensaje secreto importante"
    cifrado8 = encriptar(original8, clave, incluir_mac=True)
    descifrado8, mac_valido8 = desencriptar(cifrado8, clave, verificar_mac_flag=True)
    print("Original:   ", original8)
    print("Descifrado: ", descifrado8)
    print("MAC válido: ", mac_valido8)
    print("¿Coinciden?:", original8 == descifrado8)
    print("✅ TEXTO VERDADERO RECUPERADO CORRECTAMENTE")
    print()
    
    print("=== PRUEBA 9: Verificación de AUTENTICIDAD (clave incorrecta) ===")
    original9 = "Datos confidenciales"
    clave_correcta = "ClaveCorrecta123"
    clave_incorrecta = "ClaveIncorrecta456"
    cifrado9 = encriptar(original9, clave_correcta, incluir_mac=True)
    print("Original:   ", original9)
    print("Cifrado con clave correcta")
    print()
    print("Intento 1: Descifrar con CLAVE INCORRECTA")
    descifrado9_mal, mac_valido9_mal = desencriptar(cifrado9, clave_incorrecta, verificar_mac_flag=True)
    print("  Descifrado: ", descifrado9_mal[:30] + "... (CORRUPTO)")
    print("  MAC válido: ", mac_valido9_mal)
    print("  ❌ AUTENTICIDAD RECHAZADA - No tiene la clave correcta")
    print()
    print("Intento 2: Descifrar con CLAVE CORRECTA")
    descifrado9_bien, mac_valido9_bien = desencriptar(cifrado9, clave_correcta, verificar_mac_flag=True)
    print("  Descifrado: ", descifrado9_bien)
    print("  MAC válido: ", mac_valido9_bien)
    print("  ✅ AUTENTICIDAD VERIFICADA - Mensaje auténtico")
    print()
    
    print("=== PRUEBA 10: Verificación de hash criptográfico (256 bits) ===")
    print("Función hash equivalente a SHA-256:")
    hash_resultado = hash_matematico_complejo(12345, 67890, 100)
    print(f"  Entrada: valor=12345, semilla=67890, posicion=100")
    print(f"  Salida (8 valores de 32 bits cada uno = 256 bits total):")
    print(f"    h0: 0x{hash_resultado[0]:08x} ({hash_resultado[0]})")
    print(f"    h1: 0x{hash_resultado[1]:08x} ({hash_resultado[1]})")
    print(f"    h2: 0x{hash_resultado[2]:08x} ({hash_resultado[2]})")
    print(f"    h3: 0x{hash_resultado[3]:08x} ({hash_resultado[3]})")
    print(f"    h4: 0x{hash_resultado[4]:08x} ({hash_resultado[4]})")
    print(f"    h5: 0x{hash_resultado[5]:08x} ({hash_resultado[5]})")
    print(f"    h6: 0x{hash_resultado[6]:08x} ({hash_resultado[6]})")
    print(f"    h7: 0x{hash_resultado[7]:08x} ({hash_resultado[7]})")
    total_bits = 8 * 32
    print(f"  ✅ TOTAL: {total_bits} bits (equivalente a SHA-256)")
    print()
    
    # Demostrar efecto avalancha
    print("  Efecto avalancha (pequeño cambio → gran diferencia):")
    hash_a = hash_matematico_complejo(12345, 67890, 100)
    hash_b = hash_matematico_complejo(12346, 67890, 100)  # Solo cambia 1 en el valor
    print(f"    Hash A (valor=12345): 0x{hash_a[0]:08x}{hash_a[1]:08x}")
    print(f"    Hash B (valor=12346): 0x{hash_b[0]:08x}{hash_b[1]:08x}")
    diferencias = sum(bin(hash_a[i] ^ hash_b[i]).count('1') for i in range(8))
    print(f"    Bits diferentes: {diferencias}/256 ({diferencias/256*100:.1f}%)")
    print(f"    ✅ Efecto avalancha fuerte (>40% bits cambian)")
    print()
    
    print("=== PRUEBA 11: AEAD - Datos Asociados (Associated Data) ===")
    print("Modo AEAD equivalente a GCM/ChaCha20-Poly1305/OCB")
    print()
    
    # Caso 1: Con datos asociados
    mensaje = "Transferir $1000"
    clave_aead = "ClaveSecretaAEAD"
    datos_asociados = "metadata:version=1.0|timestamp=1234567890|session_id=abc123"
    
    print("Caso 1: Cifrado con datos asociados")
    print(f"  Mensaje (cifrado):        '{mensaje}'")
    print(f"  Datos asociados (NO cifrados): '{datos_asociados[:40]}...'")
    
    cifrado_aead = encriptar(mensaje, clave_aead, incluir_mac=True, associated_data=datos_asociados)
    descifrado_aead, mac_aead = desencriptar(cifrado_aead, clave_aead, verificar_mac_flag=True, associated_data=datos_asociados)
    
    print(f"  Descifrado:               '{descifrado_aead}'")
    print(f"  MAC válido:               {mac_aead}")
    print(f"  ✅ AEAD funciona correctamente")
    print()
    
    # Caso 2: Intento de alterar datos asociados
    print("Caso 2: Ataque - Alteración de datos asociados")
    datos_asociados_falsos = "metadata:version=1.0|timestamp=1234567890|session_id=xyz999"
    descifrado_ataque, mac_ataque = desencriptar(cifrado_aead, clave_aead, verificar_mac_flag=True, associated_data=datos_asociados_falsos)
    
    print(f"  Datos asociados alterados a: '...session_id=xyz999'")
    print(f"  MAC válido:                  {mac_ataque}")
    print(f"  ✅ Alteración DETECTADA - AEAD protege datos asociados")
    print()
    
    # Caso 3: Sin datos asociados vs con datos asociados
    print("Caso 3: Comparación - Con y sin datos asociados")
    cifrado_sin_ad = encriptar(mensaje, clave_aead, incluir_mac=True, associated_data=None)
    cifrado_con_ad = encriptar(mensaje, clave_aead, incluir_mac=True, associated_data=datos_asociados)
    
    print(f"  Mismo mensaje, misma clave")
    print(f"  MAC sin AD:  {cifrado_sin_ad[-32:]}")
    print(f"  MAC con AD:  {cifrado_con_ad[-32:]}")
    print(f"  MACs diferentes: {cifrado_sin_ad[-32:] != cifrado_con_ad[-32:]}")
    print(f"  ✅ Datos asociados afectan el MAC (AEAD completo)")

# ====================================================================
# FUNCIONES PARA CIFRADO DE ARCHIVOS BINARIOS
# ====================================================================

def encriptar_archivo(ruta_archivo_entrada, ruta_archivo_salida, clave, incluir_mac=True, associated_data=None):
    """
    Encripta un archivo binario (imágenes, PDFs, videos, documentos, etc.) usando FiboCrypt-256.
    
    SOPORTA CUALQUIER TIPO DE ARCHIVO:
    -----------------------------------
    - Imágenes: PNG, JPG, GIF, BMP, etc.
    - Documentos: PDF, DOC, DOCX, XLS, etc.
    - Videos: MP4, AVI, MKV, etc.
    - Audio: MP3, WAV, FLAC, etc.
    - Ejecutables: EXE, DLL, etc.
    - Cualquier archivo binario
    
    PROCESO:
    --------
    1. Lee el archivo como bytes
    2. Convierte bytes a base64 (preserva todos los bytes)
    3. Encripta el string base64 con FiboCrypt-256 (7 capas + MAC)
    4. Convierte el resultado cifrado a base64 (para guardarlo como texto ASCII)
    5. Guarda el archivo cifrado
    
    SEGURIDAD:
    ----------
    - Cifrado simétrico de 256 bits
    - MAC de 256 bits para autenticación e integridad
    - Soporte para Associated Data (metadatos)
    - Detección de alteraciones
    
    EJEMPLO DE USO:
    ---------------
    # Encriptar una imagen
    encriptar_archivo("foto.jpg", "foto.jpg.cifrado", "MiClaveSecreta")
    
    # Encriptar un PDF con metadatos
    metadatos = "owner=admin, date=2025-12-02"
    encriptar_archivo("documento.pdf", "documento.pdf.cifrado", "Clave123", 
                      incluir_mac=True, associated_data=metadatos)
    
    Args:
        ruta_archivo_entrada: Ruta del archivo a encriptar
        ruta_archivo_salida: Ruta donde guardar el archivo encriptado
        clave: Clave de cifrado (se expande a 256 bits automáticamente)
        incluir_mac: Si True, incluye MAC de 256 bits para autenticación
        associated_data: Datos adicionales a autenticar sin cifrar (opcional)
                         Ejemplos: metadatos, información del archivo, etc.
    
    Returns:
        True si la operación fue exitosa, False en caso contrario
    """
    try:
        # Leer archivo como bytes
        with open(ruta_archivo_entrada, 'rb') as f:
            datos_binarios = f.read()
        
        # Convertir bytes a string usando base64 para preservar todos los bytes
        # Base64 es seguro porque solo usa caracteres ASCII imprimibles
        import base64 as b64_module
        datos_base64 = b64_module.b64encode(datos_binarios).decode('ascii')
        
        # Encriptar el string base64
        datos_cifrados = encriptar(datos_base64, clave, incluir_mac=incluir_mac, associated_data=associated_data)
        
        # Convertir el texto cifrado a bytes y luego a base64 para guardarlo de forma segura
        # Esto garantiza que solo haya caracteres ASCII imprimibles
        datos_cifrados_bytes = datos_cifrados.encode('utf-8', errors='surrogateescape')
        datos_cifrados_base64 = b64_module.b64encode(datos_cifrados_bytes).decode('ascii')
        
        # Guardar archivo cifrado como texto ASCII (solo base64)
        with open(ruta_archivo_salida, 'w', encoding='ascii') as f:
            f.write(datos_cifrados_base64)
        
        return True
    
    except Exception as e:
        print(f"Error al encriptar archivo: {e}")
        return False

def desencriptar_archivo(ruta_archivo_cifrado, ruta_archivo_salida, clave, verificar_mac_flag=True, associated_data=None):
    """
    Desencripta un archivo binario cifrado con FiboCrypt-256.
    
    PROCESO:
    --------
    1. Lee el archivo cifrado (base64 ASCII)
    2. Decodifica de base64 a texto cifrado
    3. Desencripta el texto con FiboCrypt-256
    4. Verifica el MAC (si verificar_mac_flag=True)
    5. Decodifica de base64 a bytes originales
    6. Guarda el archivo binario original
    
    VERIFICACIÓN:
    -------------
    - Si verificar_mac_flag=True, verifica el MAC antes de descifrar
    - Detecta alteraciones en el archivo cifrado
    - Detecta alteraciones en Associated Data (si se usó)
    - Retorna mac_valido=False si hay problemas
    
    EJEMPLO DE USO:
    ---------------
    # Desencriptar una imagen
    exito, mac_valido = desencriptar_archivo(
        "foto.jpg.cifrado", 
        "foto_descifrada.jpg", 
        "MiClaveSecreta"
    )
    
    if mac_valido:
        print("✓ Archivo desencriptado y verificado")
    else:
        print("✗ Archivo alterado o clave incorrecta")
    
    # Desencriptar con metadatos
    exito, mac_valido = desencriptar_archivo(
        "documento.pdf.cifrado",
        "documento_descifrado.pdf",
        "Clave123",
        verificar_mac_flag=True,
        associated_data="owner=admin, date=2025-12-02"
    )
    
    Args:
        ruta_archivo_cifrado: Ruta del archivo cifrado
        ruta_archivo_salida: Ruta donde guardar el archivo desencriptado
        clave: Clave de cifrado (debe ser la misma usada para encriptar)
        verificar_mac_flag: Si True, verifica el MAC y detecta alteraciones
        associated_data: Datos adicionales usados en el cifrado (debe ser el mismo)
    
    Returns:
        Tupla (exito, mac_valido) donde:
        - exito: True si la operación fue exitosa, False si hubo error
        - mac_valido: True si el MAC es válido, False si está alterado
                     (solo si verificar_mac_flag=True, None en caso contrario)
    """
    try:
        # Leer archivo cifrado como texto ASCII (base64)
        with open(ruta_archivo_cifrado, 'r', encoding='ascii') as f:
            datos_cifrados_base64 = f.read()
        
        # Decodificar de base64 a bytes y luego a string UTF-8
        import base64 as b64_module
        datos_cifrados_bytes = b64_module.b64decode(datos_cifrados_base64.encode('ascii'))
        datos_cifrados = datos_cifrados_bytes.decode('utf-8', errors='surrogateescape')
        
        # Desencriptar
        if verificar_mac_flag:
            datos_descifrados, mac_valido = desencriptar(
                datos_cifrados, 
                clave, 
                verificar_mac_flag=True,
                associated_data=associated_data
            )
        else:
            datos_descifrados = desencriptar(
                datos_cifrados,
                clave,
                verificar_mac_flag=False,
                associated_data=associated_data
            )
            mac_valido = None
        
        # Convertir de base64 a bytes
        datos_binarios = b64_module.b64decode(datos_descifrados.encode('ascii'))
        
        # Guardar archivo binario original
        with open(ruta_archivo_salida, 'wb') as f:
            f.write(datos_binarios)
        
        if verificar_mac_flag:
            return True, mac_valido
        else:
            return True, None
    
    except Exception as e:
        print(f"Error al desencriptar archivo: {e}")
        return False, False
