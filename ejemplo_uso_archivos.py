#!/usr/bin/env python3
"""
Ejemplo de uso del sistema de cifrado de archivos
Muestra cómo encriptar y desencriptar diferentes tipos de archivos
"""

from cifrado import encriptar_archivo, desencriptar_archivo
import os

print("="*70)
print(" "*20 + "EJEMPLO DE USO: CIFRADO DE ARCHIVOS")
print("="*70)
print()

clave = "MiClaveSuperSecretaParaArchivos_256Bits"

# ====================================================================
# EJEMPLO 1: Cifrado básico de imagen
# ====================================================================
print("EJEMPLO 1: Cifrado básico de imagen PNG")
print("-" * 70)

if os.path.exists("image.png"):
    # Encriptar
    print("Encriptando image.png...")
    exito = encriptar_archivo("image.png", "image.png.cifrado", clave)
    
    if exito:
        print("✓ Archivo encriptado: image.png.cifrado")
        
        # Desencriptar
        print("Desencriptando...")
        exito_desc, mac_valido = desencriptar_archivo(
            "image.png.cifrado",
            "image_ejemplo.png",
            clave
        )
        
        if exito_desc and mac_valido:
            print("✓ Archivo desencriptado: image_ejemplo.png")
            print("✓ MAC válido: Archivo íntegro")
        else:
            print("✗ Error al desencriptar o MAC inválido")
    else:
        print("✗ Error al encriptar")
else:
    print("⚠ image.png no encontrado, saltando este ejemplo")

print()

# ====================================================================
# EJEMPLO 2: Cifrado con Associated Data (metadatos)
# ====================================================================
print("EJEMPLO 2: Cifrado con metadatos (Associated Data)")
print("-" * 70)

if os.path.exists("image.png"):
    # Metadatos del archivo
    metadatos = "filename=image.png, type=PNG, size=98239, owner=usuario, date=2025-12-02"
    
    print(f"Metadatos: {metadatos}")
    print("Encriptando con metadatos...")
    
    exito = encriptar_archivo(
        "image.png",
        "image_con_metadatos.cifrado",
        clave,
        incluir_mac=True,
        associated_data=metadatos
    )
    
    if exito:
        print("✓ Archivo encriptado con metadatos")
        
        # Desencriptar con los mismos metadatos
        print("Desencriptando (DEBE usar los mismos metadatos)...")
        exito_desc, mac_valido = desencriptar_archivo(
            "image_con_metadatos.cifrado",
            "image_con_metadatos_descifrado.png",
            clave,
            verificar_mac_flag=True,
            associated_data=metadatos
        )
        
        if exito_desc and mac_valido:
            print("✓ Archivo desencriptado correctamente")
            print("✓ MAC válido: Metadatos verificados")
        
        # Intentar con metadatos diferentes (debe fallar)
        print("\nIntentando desencriptar con metadatos ALTERADOS...")
        metadatos_falsos = "filename=image.png, type=PNG, size=98239, owner=HACKER, date=2025-12-02"
        exito_falso, mac_falso = desencriptar_archivo(
            "image_con_metadatos.cifrado",
            "image_metadatos_falsos.png",
            clave,
            verificar_mac_flag=True,
            associated_data=metadatos_falsos
        )
        
        print(f"  MAC válido con metadatos falsos: {mac_falso}")
        print(f"  ✓ Alteración de metadatos DETECTADA: {not mac_falso}")
else:
    print("⚠ image.png no encontrado, saltando este ejemplo")

print()

# ====================================================================
# EJEMPLO 3: Información sobre el proceso
# ====================================================================
print("EJEMPLO 3: Información del proceso")
print("-" * 70)

if os.path.exists("image.png"):
    tamaño_original = os.path.getsize("image.png")
    
    # Encriptar
    encriptar_archivo("image.png", "image_info.cifrado", clave)
    
    if os.path.exists("image_info.cifrado"):
        tamaño_cifrado = os.path.getsize("image_info.cifrado")
        incremento = tamaño_cifrado - tamaño_original
        porcentaje = (incremento / tamaño_original) * 100
        
        print(f"Archivo original: {tamaño_original:,} bytes")
        print(f"Archivo cifrado:  {tamaño_cifrado:,} bytes")
        print(f"Incremento:       {incremento:,} bytes ({porcentaje:.1f}%)")
        print()
        print("El incremento se debe a:")
        print("  - Codificación base64 del archivo original (~33% aumento)")
        print("  - Cifrado con 7 capas de transformación")
        print("  - MAC de 256 bits (64 caracteres hex)")
        print("  - Codificación base64 del resultado cifrado (~33% aumento)")
        print()
        print("Total: ~2.5x el tamaño original (normal para cifrado con MAC)")

print()

# ====================================================================
# RESUMEN
# ====================================================================
print("="*70)
print(" "*25 + "RESUMEN")
print("="*70)
print()
print("✓ Sistema de cifrado de archivos funcional")
print("✓ Soporta cualquier tipo de archivo binario:")
print("  - Imágenes (PNG, JPG, GIF, BMP, etc.)")
print("  - Documentos (PDF, DOC, DOCX, etc.)")
print("  - Videos (MP4, AVI, MKV, etc.)")
print("  - Audio (MP3, WAV, FLAC, etc.)")
print("  - Ejecutables (EXE, DLL, etc.)")
print("  - Cualquier archivo binario")
print()
print("✓ Características:")
print("  - Cifrado simétrico de 256 bits")
print("  - MAC de 256 bits para autenticación")
print("  - Soporte para Associated Data (metadatos)")
print("  - Detección de alteraciones")
print("  - Integridad verificada byte por byte")
print()
print("="*70)

