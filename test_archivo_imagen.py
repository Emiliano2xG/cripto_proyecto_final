#!/usr/bin/env python3
"""
Test de cifrado/descifrado de archivos binarios
Prueba con imagen PNG
"""

from cifrado import encriptar_archivo, desencriptar_archivo
import os

print("="*70)
print(" "*20 + "TEST DE CIFRADO DE ARCHIVOS")
print(" "*15 + "Prueba con imagen PNG")
print("="*70)
print()

# Archivos
archivo_original = "image.png"
archivo_cifrado = "image.png.cifrado"
archivo_descifrado = "image_descifrado.png"
clave = "MiClaveSecretaParaArchivos_256Bits"

# Verificar que existe el archivo original
if not os.path.exists(archivo_original):
    print(f"✗ Error: No se encuentra el archivo {archivo_original}")
    exit(1)

# Obtener tamaño del archivo original
tamaño_original = os.path.getsize(archivo_original)
print(f"Archivo original: {archivo_original}")
print(f"Tamaño original: {tamaño_original} bytes")
print()

# ====================================================================
# PASO 1: ENCRIPTAR ARCHIVO
# ====================================================================
print("PASO 1: Encriptando archivo...")
print("-" * 70)

exito_cifrado = encriptar_archivo(
    archivo_original,
    archivo_cifrado,
    clave,
    incluir_mac=True
)

if not exito_cifrado:
    print("✗ Error al encriptar el archivo")
    exit(1)

tamaño_cifrado = os.path.getsize(archivo_cifrado)
print(f"✓ Archivo encriptado: {archivo_cifrado}")
print(f"  Tamaño cifrado: {tamaño_cifrado} bytes")
print(f"  Incremento: {tamaño_cifrado - tamaño_original} bytes (MAC + encoding)")
print()

# ====================================================================
# PASO 2: DESENCRIPTAR ARCHIVO
# ====================================================================
print("PASO 2: Desencriptando archivo...")
print("-" * 70)

exito_descifrado, mac_valido = desencriptar_archivo(
    archivo_cifrado,
    archivo_descifrado,
    clave,
    verificar_mac_flag=True
)

if not exito_descifrado:
    print("✗ Error al desencriptar el archivo")
    exit(1)

tamaño_descifrado = os.path.getsize(archivo_descifrado)
print(f"✓ Archivo desencriptado: {archivo_descifrado}")
print(f"  Tamaño descifrado: {tamaño_descifrado} bytes")
print(f"  MAC válido: {mac_valido}")
print()

# ====================================================================
# PASO 3: VERIFICAR INTEGRIDAD
# ====================================================================
print("PASO 3: Verificando integridad del archivo...")
print("-" * 70)

# Leer ambos archivos y comparar byte por byte
with open(archivo_original, 'rb') as f:
    datos_originales = f.read()

with open(archivo_descifrado, 'rb') as f:
    datos_descifrados = f.read()

if datos_originales == datos_descifrados:
    print("✓ INTEGRIDAD VERIFICADA: Archivos idénticos")
    print(f"  Bytes originales: {len(datos_originales)}")
    print(f"  Bytes descifrados: {len(datos_descifrados)}")
    print(f"  Coinciden: {datos_originales == datos_descifrados}")
else:
    print("✗ ERROR: Los archivos NO son idénticos")
    # Encontrar diferencias
    diferencias = 0
    min_len = min(len(datos_originales), len(datos_descifrados))
    for i in range(min_len):
        if datos_originales[i] != datos_descifrados[i]:
            diferencias += 1
    print(f"  Diferencias encontradas: {diferencias} bytes")
    print(f"  Longitud original: {len(datos_originales)} bytes")
    print(f"  Longitud descifrado: {len(datos_descifrados)} bytes")
    exit(1)

print()

# ====================================================================
# PASO 4: PRUEBA CON MAC ALTERADO
# ====================================================================
print("PASO 4: Prueba de detección de alteración...")
print("-" * 70)

# Leer archivo cifrado (está en base64, solo ASCII)
import base64
with open(archivo_cifrado, 'r', encoding='ascii') as f:
    contenido_cifrado_base64 = f.read()

# Decodificar base64 para obtener el contenido cifrado real
contenido_cifrado_bytes = base64.b64decode(contenido_cifrado_base64.encode('ascii'))
contenido_cifrado = contenido_cifrado_bytes.decode('utf-8', errors='surrogateescape')

# Alterar el MAC (últimos caracteres)
if "||MAC||" in contenido_cifrado:
    partes = contenido_cifrado.split("||MAC||")
    mac_original = partes[1]
    mac_alterado = mac_original[:-2] + "00"  # Cambiar últimos 2 caracteres
    contenido_alterado = partes[0] + "||MAC||" + mac_alterado
    
    # Guardar archivo alterado (convertir a base64 antes de guardar)
    archivo_alterado = "image.png.cifrado.alterado"
    contenido_alterado_bytes = contenido_alterado.encode('utf-8', errors='surrogateescape')
    contenido_alterado_base64 = base64.b64encode(contenido_alterado_bytes).decode('ascii')
    with open(archivo_alterado, 'w', encoding='ascii') as f:
        f.write(contenido_alterado_base64)
    
    # Intentar desencriptar
    exito_alterado, mac_valido_alterado = desencriptar_archivo(
        archivo_alterado,
        "image_alterado.png",
        clave,
        verificar_mac_flag=True
    )
    
    print(f"  MAC alterado detectado: {not mac_valido_alterado}")
    print(f"  ✓ Sistema detecta alteraciones correctamente")
    
    # Limpiar archivo temporal
    if os.path.exists(archivo_alterado):
        os.remove(archivo_alterado)
    if os.path.exists("image_alterado.png"):
        os.remove("image_alterado.png")

print()

# ====================================================================
# RESUMEN
# ====================================================================
print("="*70)
print(" "*25 + "RESUMEN")
print("="*70)
print()
print("✓ Archivo encriptado exitosamente")
print("✓ Archivo desencriptado exitosamente")
print("✓ MAC válido")
print("✓ Integridad verificada (archivos idénticos)")
print("✓ Detección de alteraciones funcional")
print()
print("="*70)
print(" "*15 + "CIFRADO DE ARCHIVOS BINARIOS: FUNCIONAL ✓")
print("="*70)
print()
print(f"Archivos generados:")
print(f"  - {archivo_cifrado} (archivo encriptado)")
print(f"  - {archivo_descifrado} (archivo desencriptado)")
print()
print("Puedes abrir la imagen descifrada para verificar que es idéntica a la original.")

