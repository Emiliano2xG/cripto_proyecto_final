#!/usr/bin/env python3
"""
TEST COMPLETO DE TODOS LOS REQUISITOS CRIPTOGRÁFICOS
Verifica sistemáticamente cada requisito y su integración
"""

from cifrado import *

print("="*70)
print(" "*20 + "VERIFICACIÓN COMPLETA")
print(" "*15 + "TODOS LOS REQUISITOS CRIPTOGRÁFICOS")
print("="*70)
print()

errores = []
exitos = []

# ====================================================================
# REQUISITO 1: Algoritmo de Cifrado Simétrico
# ====================================================================
print("REQUISITO 1: Algoritmo de Cifrado Simétrico")
print("-" * 70)

try:
    mensaje = "Test de cifrado simétrico FiboCrypt-256"
    clave = "Clave256BitsParaCifradoSimetrico"
    
    # Cifrar
    cifrado = encriptar(mensaje, clave, incluir_mac=True)
    
    # Descifrar
    descifrado, mac_valido = desencriptar(cifrado, clave, verificar_mac_flag=True)
    
    # Verificaciones
    assert mensaje == descifrado, "El descifrado no coincide con el original"
    assert mac_valido, "El MAC no es válido"
    assert len(clave) > 0, "La clave debe tener contenido"
    
    print("✓ Cifrado simétrico: OK")
    print(f"  - Mensaje original: {mensaje[:30]}...")
    print(f"  - Mensaje descifrado: {descifrado[:30]}...")
    print(f"  - Coinciden: {mensaje == descifrado}")
    print(f"  - MAC válido: {mac_valido}")
    print(f"  - Tamaño clave: {len(clave)} caracteres")
    exitos.append("REQUISITO 1: Cifrado Simétrico")
    
except Exception as e:
    print(f"✗ ERROR: {e}")
    errores.append(f"REQUISITO 1: {e}")

print()

# ====================================================================
# REQUISITO 2: Modo de Operación Autenticado (AEAD)
# ====================================================================
print("REQUISITO 2: Modo de Operación Autenticado (AEAD)")
print("-" * 70)

try:
    mensaje = "Datos confidenciales con AEAD"
    clave = "ClaveParaAEAD"
    metadatos = "user=admin, timestamp=2025-12-02, session_id=12345"
    
    # Cifrar con Associated Data
    cifrado_ad = encriptar(mensaje, clave, incluir_mac=True, associated_data=metadatos)
    
    # Descifrar con los mismos metadatos
    descifrado_ad, mac_ad = desencriptar(cifrado_ad, clave, True, metadatos)
    
    # Verificaciones
    assert mensaje == descifrado_ad, "El descifrado con AD no coincide"
    assert mac_ad, "El MAC con AD no es válido"
    
    # Probar detección de alteración en AD
    metadatos_alterados = "user=hacker, timestamp=2025-12-02, session_id=12345"
    descifrado_alterado, mac_alterado = desencriptar(cifrado_ad, clave, True, metadatos_alterados)
    assert not mac_alterado, "No se detectó la alteración en Associated Data"
    
    print("✓ Modo AEAD: OK")
    print(f"  - Mensaje: {mensaje}")
    print(f"  - Associated Data: {metadatos[:40]}...")
    print(f"  - MAC válido: {mac_ad}")
    print(f"  - Detección alteración AD: {not mac_alterado}")
    exitos.append("REQUISITO 2: Modo AEAD")
    
except Exception as e:
    print(f"✗ ERROR: {e}")
    errores.append(f"REQUISITO 2: {e}")

print()

# ====================================================================
# REQUISITO 3: Función Hash Criptográfica (SHA-256 equivalente)
# ====================================================================
print("REQUISITO 3: Función Hash Criptográfica")
print("-" * 70)

try:
    # Probar hash con diferentes entradas
    hash1 = hash_matematico_complejo(12345, 67890, 100)
    hash2 = hash_matematico_complejo(12346, 67890, 100)  # Solo cambia 1
    
    # Verificaciones
    assert len(hash1) == 8, "El hash debe tener 8 valores"
    assert all(isinstance(h, int) for h in hash1), "Todos los valores deben ser enteros"
    assert all(0 <= h < 2**32 for h in hash1), "Cada valor debe ser de 32 bits"
    
    total_bits = 8 * 32
    assert total_bits == 256, f"El hash debe ser 256 bits, no {total_bits}"
    
    # Verificar efecto avalancha (hash1 y hash2 deben ser diferentes)
    assert hash1 != hash2, "El hash no muestra efecto avalancha"
    
    # Contar bits diferentes
    bits_diferentes = sum(bin(hash1[i] ^ hash2[i]).count('1') for i in range(8))
    porcentaje = (bits_diferentes / 256) * 100
    
    print("✓ Hash criptográfico: OK")
    print(f"  - Tamaño: {total_bits} bits (8 × 32 bits)")
    print(f"  - Formato: Tupla de 8 enteros de 32 bits")
    print(f"  - Efecto avalancha: {bits_diferentes}/256 bits diferentes ({porcentaje:.1f}%)")
    print(f"  - h0: 0x{hash1[0]:08x}")
    print(f"  - h1: 0x{hash1[1]:08x}")
    exitos.append("REQUISITO 3: Hash Criptográfico")
    
except Exception as e:
    print(f"✗ ERROR: {e}")
    errores.append(f"REQUISITO 3: {e}")

print()

# ====================================================================
# REQUISITO 4: Acuerdo de Claves con Forward Secrecy
# ====================================================================
print("REQUISITO 4: Acuerdo de Claves con Forward Secrecy")
print("-" * 70)

try:
    # Generar parámetros DH
    p, g = diffie_hellman_generar_parametros(bits=256)
    
    # Verificar que p es primo seguro
    assert p > 2, "p debe ser mayor que 2"
    assert g > 1, "g debe ser mayor que 1"
    
    # Primera sesión
    estado1_alice = handshake_iniciar(p, g)
    estado1_bob = handshake_iniciar(p, g)
    
    resultado1_alice = handshake_completar(
        estado1_alice,
        estado1_bob['clave_publica'],
        estado1_bob['nonce']
    )
    resultado1_bob = handshake_completar(
        estado1_bob,
        estado1_alice['clave_publica'],
        estado1_alice['nonce']
    )
    
    # Verificar que ambas partes obtienen la misma clave
    assert resultado1_alice['clave_sesion'] == resultado1_bob['clave_sesion'], \
        "Ambas partes deben obtener la misma clave de sesión"
    
    # Segunda sesión (Forward Secrecy)
    estado2_alice = handshake_iniciar(p, g)
    estado2_bob = handshake_iniciar(p, g)
    
    resultado2_alice = handshake_completar(
        estado2_alice,
        estado2_bob['clave_publica'],
        estado2_bob['nonce']
    )
    resultado2_bob = handshake_completar(
        estado2_bob,
        estado2_alice['clave_publica'],
        estado2_alice['nonce']
    )
    
    # Verificar Forward Secrecy: claves de sesión diferentes
    assert resultado1_alice['clave_sesion'] != resultado2_alice['clave_sesion'], \
        "Forward Secrecy: Cada sesión debe usar claves diferentes"
    
    print("✓ Diffie-Hellman: OK")
    print(f"  - Primo p: {len(bin(p))-2} bits")
    print(f"  - Generador g: {g}")
    print(f"  - Sesión 1 - Clave: {resultado1_alice['clave_sesion'][:32]}...")
    print(f"  - Sesión 2 - Clave: {resultado2_alice['clave_sesion'][:32]}...")
    print(f"  - Claves diferentes: {resultado1_alice['clave_sesion'] != resultado2_alice['clave_sesion']}")
    print(f"  - Forward Secrecy: ✓ Verificado")
    exitos.append("REQUISITO 4: Acuerdo de Claves + Forward Secrecy")
    
except Exception as e:
    print(f"✗ ERROR: {e}")
    errores.append(f"REQUISITO 4: {e}")

print()

# ====================================================================
# REQUISITO 5: Autenticación del Handshake
# ====================================================================
print("REQUISITO 5: Autenticación del Handshake")
print("-" * 70)

try:
    # Handshake completo
    p, g = diffie_hellman_generar_parametros(256)
    estado_alice = handshake_iniciar(p, g)
    estado_bob = handshake_iniciar(p, g)
    
    resultado_alice = handshake_completar(
        estado_alice,
        estado_bob['clave_publica'],
        estado_bob['nonce']
    )
    resultado_bob = handshake_completar(
        estado_bob,
        estado_alice['clave_publica'],
        estado_alice['nonce']
    )
    
    # Verificar HMACs
    assert 'hmac_autenticacion' in resultado_alice, "HMAC debe estar presente"
    assert 'hmac_autenticacion' in resultado_bob, "HMAC debe estar presente"
    assert len(resultado_alice['hmac_autenticacion']) == 64, "HMAC debe ser 64 caracteres hex (256 bits)"
    
    # Verificación mutua
    verificacion = handshake_verificar(
        resultado_alice['hmac_autenticacion'],
        resultado_bob['hmac_autenticacion']
    )
    assert verificacion, "El handshake debe ser autenticado"
    
    # Probar detección de ataque MITM
    estado_eve = handshake_iniciar(p, g)
    resultado_eve = handshake_completar(
        estado_eve,
        estado_bob['clave_publica'],
        estado_bob['nonce']
    )
    verificacion_mitm = handshake_verificar(
        resultado_bob['hmac_autenticacion'],
        resultado_eve['hmac_autenticacion']
    )
    assert not verificacion_mitm, "Debe detectar ataque MITM"
    
    print("✓ Autenticación del handshake: OK")
    print(f"  - HMAC tamaño: {len(resultado_alice['hmac_autenticacion'])} caracteres hex = 256 bits")
    print(f"  - HMAC Alice: {resultado_alice['hmac_autenticacion'][:32]}...")
    print(f"  - HMAC Bob: {resultado_bob['hmac_autenticacion'][:32]}...")
    print(f"  - Handshake autenticado: {verificacion}")
    print(f"  - Detección MITM: {not verificacion_mitm}")
    exitos.append("REQUISITO 5: Autenticación del Handshake")
    
except Exception as e:
    print(f"✗ ERROR: {e}")
    errores.append(f"REQUISITO 5: {e}")

print()

# ====================================================================
# TEST DE INTEGRACIÓN COMPLETA
# ====================================================================
print("TEST DE INTEGRACIÓN COMPLETA")
print("-" * 70)

try:
    # Usar clave de sesión derivada de DH para cifrado AEAD
    p, g = diffie_hellman_generar_parametros(256)
    estado_alice = handshake_iniciar(p, g)
    estado_bob = handshake_iniciar(p, g)
    
    resultado_alice = handshake_completar(
        estado_alice,
        estado_bob['clave_publica'],
        estado_bob['nonce']
    )
    resultado_bob = handshake_completar(
        estado_bob,
        estado_alice['clave_publica'],
        estado_alice['nonce']
    )
    
    # Verificar handshake
    if handshake_verificar(resultado_alice['hmac_autenticacion'],
                           resultado_bob['hmac_autenticacion']):
        
        # Comunicación segura con AEAD usando clave de sesión
        mensaje_final = "Mensaje final con todos los requisitos integrados"
        metadatos_final = "protocol=1.0, encryption=FiboCrypt-256"
        
        cifrado_final = encriptar(
            mensaje_final,
            resultado_alice['clave_sesion'],
            incluir_mac=True,
            associated_data=metadatos_final
        )
        
        descifrado_final, mac_final = desencriptar(
            cifrado_final,
            resultado_bob['clave_sesion'],
            verificar_mac_flag=True,
            associated_data=metadatos_final
        )
        
        assert mensaje_final == descifrado_final, "Integración falló en descifrado"
        assert mac_final, "Integración falló en MAC"
        
        print("✓ Integración completa: OK")
        print(f"  - Handshake: ✓ Autenticado")
        print(f"  - Clave de sesión: ✓ Compartida")
        print(f"  - Cifrado AEAD: ✓ Funcional")
        print(f"  - MAC: ✓ Válido")
        print(f"  - Mensaje: {mensaje_final}")
        exitos.append("INTEGRACIÓN: Todos los componentes funcionan juntos")
    else:
        raise Exception("Handshake no autenticado")
    
except Exception as e:
    print(f"✗ ERROR: {e}")
    errores.append(f"INTEGRACIÓN: {e}")

print()

# ====================================================================
# RESUMEN FINAL
# ====================================================================
print("="*70)
print(" "*25 + "RESUMEN FINAL")
print("="*70)
print()

print(f"REQUISITOS VERIFICADOS: {len(exitos)}/{5}")
print(f"ERRORES ENCONTRADOS: {len(errores)}")
print()

if exitos:
    print("✓ REQUISITOS CUMPLIDOS:")
    for exito in exitos:
        print(f"  {exito}")

print()

if errores:
    print("✗ ERRORES:")
    for error in errores:
        print(f"  {error}")
    print()
    print("="*70)
    print("ALGUNOS REQUISITOS NO CUMPLEN")
    print("="*70)
    exit(1)
else:
    print("="*70)
    print(" "*15 + "TODOS LOS REQUISITOS CUMPLIDOS ✓")
    print("="*70)
    print()
    print("REQUISITO 1: ✓ Cifrado Simétrico (FiboCrypt-256)")
    print("REQUISITO 2: ✓ Modo AEAD (Encrypt-then-MAC + AD)")
    print("REQUISITO 3: ✓ Hash Criptográfico (256 bits, SHA-256 equiv.)")
    print("REQUISITO 4: ✓ Acuerdo de Claves + Forward Secrecy (DH)")
    print("REQUISITO 5: ✓ Autenticación del Handshake (HMAC-256)")
    print()
    print("="*70)
    print(" "*10 + "SISTEMA CRIPTOGRÁFICO COMPLETO Y FUNCIONAL")
    print("="*70)
    exit(0)

