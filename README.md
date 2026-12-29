<div align="center">

# 🔐 crypto1-lab

**Laboratorio criptográfico en Python puro para Crypto1 (MIFARE Classic): simula autenticaciones y recupera claves offline con `mfkey32v2` y `mfkey64` sobre trazas sintéticas.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-0f172a?style=flat-square&logo=python&logoColor=10b981&labelColor=1e293b)](https://www.python.org)
[![Stdlib](https://img.shields.io/badge/dependencias-0-10b981?style=flat-square&labelColor=1e293b)]()
[![Tests](https://img.shields.io/badge/tests-9%2F9-10b981?style=flat-square&labelColor=1e293b)]()
[![Licencia](https://img.shields.io/badge/licencia-GPL--3.0-3b82f6?style=flat-square&logo=gnu&logoColor=60a5fa&labelColor=1e293b)](LICENSE)
[![Offline](https://img.shields.io/badge/offline-sin%20hardware-a855f7?style=flat-square&labelColor=1e293b)]()

</div>

> [!WARNING]
> Proyecto **exclusivamente educativo y de laboratorio**. Todas las trazas se generan
> en memoria a partir de una clave de juguete: no incluye claves reales, no habla con
> tarjetas ni lectores. Úsalo solo con datos sintéticos o con tarjetas y sistemas propios
> o para los que tengas autorización expresa.

---

## 📑 Índice

- [¿Qué es y qué hace?](#-qué-es-y-qué-hace)
- [Inicio rápido](#-inicio-rápido)
- [Interfaz de línea de comandos](#-interfaz-de-línea-de-comandos)
- [El cifrado Crypto1](#-el-cifrado-crypto1)
- [Cómo funcionan los ataques](#-cómo-funcionan-los-ataques)
- [PRNG débil vs. tarjeta endurecida](#-prng-débil-vs-tarjeta-endurecida)
- [Validación](#-validación)
- [Tests y rendimiento](#-tests-y-rendimiento)
- [Estructura del proyecto](#-estructura-del-proyecto)
- [Alcance y limitaciones](#-alcance-y-limitaciones)
- [Referencias, créditos y licencia](#-referencias-créditos-y-licencia)

---

## 🧭 ¿Qué es y qué hace?

`crypto1-lab` es una implementación independiente y didáctica del cifrado de flujo
**Crypto1** de MIFARE Classic y de los ataques offline clásicos **`mfkey32v2`** y
**`mfkey64`**, escrita únicamente con la biblioteca estándar de Python.

En concreto, el proyecto permite:

| Capacidad | Detalle |
| --- | --- |
| 🔧 **Simular Crypto1** | LFSR de 48 bits (registros `odd`/`even`), filtro no lineal de 20 bits, generador de flujo, rollback y PRNG de 32 bits, con la misma semántica que `crapto1` (Proxmark3). |
| 🎴 **Simular autenticaciones** | Genera trazas `(Nt, {Nr}, {Ar}, {At})` en memoria para una clave y un UID dados, con nonces débiles o aleatorios. |
| 🔑 **`mfkey32v2`** | Recupera la clave a partir de **dos** rondas con el mismo UID: `(Nt₀, {Nr}₀, {Ar}₀)` y `(Nt₁, {Nr}₁, {Ar}₁)`. |
| 🔑 **`mfkey64`** | Recupera la clave a partir de **una** traza completa: `Nt, {Nr}, {Ar}, {At}`. |
| 📡 **Analizar el PRNG** | Genera nonces débiles, los clasifica (`validate_prng_nonce`) y modela tarjetas endurecidas con `Ar`/`At` aleatorios. |
| 🧪 **Verificar resultados** | Suite `unittest` con vectores publicados y trazas sintéticas, más cruce con el binario C oficial `mfkey32v2`. |

> **En una frase:** dado el UID y las respuestas *cifradas* que intercambian tarjeta y
> lector durante la autenticación, el lab reconstruye la clave de 48 bits **si la tarjeta
> sigue el modelo clásico** (`Ar = suc⁶⁴(Nt)`), sin tocar ninguna tarjeta real.

---

## ⚡ Inicio rápido

Requisitos: **Python 3.10+** (probado en 3.14). Cero dependencias externas.

```bash
git clone https://github.com/fj2009/crypto1-lab.git
cd crypto1-lab

# Recorrido completo: vectores, ambos ataques, nonces y caso endurecido
python3 lab.py demo

# Suite de tests
python3 -m unittest discover -s tests -v
```

Salida real de `python3 lab.py demo` (los tiempos varían según la máquina):

<p align="center">
  <img src="docs/demo.svg" alt="Demostración de crypto1-lab en terminal" width="880"/>
</p>

La demo ejecuta, sobre datos **generados al vuelo**, este recorrido:

1. **Primitivas** — reproduce el vector publicado de ChameleonUltra bit a bit.
2. **`mfkey32v2`** — dos trazas sintéticas → clave recuperada y verificada.
3. **`mfkey64`** — una traza completa sintética → clave recuperada.
4. **PRNG** — nonces débiles detectados como tales frente a nonces aleatorios.
5. **Tarjeta endurecida** — con `Ar`/`At` aleatorios el ataque falla, como debe.
6. **Límites** — por qué `hardnested` queda fuera del alcance de este lab.

---

## 🖥️ Interfaz de línea de comandos

`lab.py` acepta valores hexadecimales **sin** el prefijo `0x`.

| Comando | Argumentos | Qué hace |
| --- | --- | --- |
| `demo` | — | Ejecuta todos los experimentos sintéticos. |
| `mfkey32` | `uid nt0 nr0_enc ar0_enc nt1 nr1_enc ar1_enc` | Recupera la clave con dos trazas `{Nr},{Ar}`. |
| `mfkey64` | `uid nt nr_enc ar_enc at_enc` | Recupera la clave con una traza completa. |
| `sim` | `key [--uid HEX] [--seed N] [--hardened] [--random-nonce]` | Genera una traza sintética con una clave conocida. |

```bash
# Vector del README de equipter/mfkey32v2 -> debe devolver a0a1a2a3a4a5
python3 lab.py mfkey32 2a234f80 240bd022 ad2e1687 57e6f7e4 \
                      18a4bd3e accc1a23 6f10e401

# Generar una traza de laboratorio con clave a0a1a2a3a4a5
python3 lab.py sim a0a1a2a3a4a5 --seed 3

# Simular una tarjeta endurecida (Ar/At aleatorios)
python3 lab.py sim a0a1a2a3a4a5 --hardened --seed 3
```

`mfkey32` **no exige** que los `Nt` sean consecutivos ni que provengan del PRNG débil:
basta con que `Ar` sea `suc⁶⁴(Nt)`. `mfkey64` aprovecha además `{At}` para obtener
64 bits de keystream y resolver la clave con una sola autenticación.

---

## 🔬 El cifrado Crypto1

Crypto1 es el cifrado de flujo propietario de MIFARE Classic. Su estado interno es un
**LFSR de 48 bits** dividido en dos registros de 24 bits (`odd` y `even`). En cada pulso:

- La salida es un **filtro no lineal** de 20 bits sobre `odd` (tabla de verdad de 5
  variables de entrada, implementada como LUT de 2²⁰ entradas).
- La realimentación combina los polinomios `LF_POLY_ODD = 0x29CE5C` y
  `LF_POLY_EVEN = 0x870804`, la paridad de los bits enmascarados y el bit de entrada.
- La clave de 48 bits se carga en 48 pasos; con ella se genera el keystream que cifra
  cada trama del protocolo de autenticación.

```mermaid
sequenceDiagram
    participant L as Lector
    participant T as Tarjeta
    T->>L: Nt
    L->>T: {Nr} = Nr ⊕ ks1
    T->>L: {Ar} = Ar ⊕ ks2
    L->>T: {At} = At ⊕ ks3
```

Modelo exacto implementado (idéntico a `crapto1`):

```text
s = Crypto1(key)
ks0 = s.word(uid ⊕ nt, 0)          # trazado, se descarta
ks1 = s.word(nr, 0)                # {Nr} = nr ⊕ ks1
ar  = prng_successor(nt, 64)
ks2 = s.word(0, 0)                 # {Ar} = ar ⊕ ks2
at  = prng_successor(nt, 96)
ks3 = s.word(0, 0)                 # {At} = at ⊕ ks3
```

`prng_successor(x, n)` es el LFSR de 16 bits con realimentación XOR de los bits
16, 18, 19 y 21 que genera el `Nt` de las tarjetas clásicas. El rollback permite
retroceder el LFSR estado a estado a partir de un keystream conocido.

---

## 🧩 Cómo funcionan los ataques

### `mfkey32v2` — dos trazas

```text
ks2   = {Ar} ⊕ prng_successor(Nt, 64)
estados = lfsr_recovery32(ks2, 0)      # ~2¹⁶ candidatos compatibles con 32 bits
para cada estado:
    rollback({Ar}, fb=0)
    rollback({Nr}, fb=1)
    rollback(uid ⊕ Nt, fb=0)
    clave = get_lfsr()
    validar con la segunda traza ({Nr}₁, {Ar}₁)
```

- `lfsr_recovery32` separa el keystream en bits pares e impares, construye las tablas
  de estados compatibles con los 10 primeros bits y las extiende en 4 rondas de 4 bits,
  intersectando por el byte alto e incorporando los bits de entrada en el camino.
- Con solo 32 bits de keystream hay ~2¹⁶ estados posibles (la clave nunca es única);
  la segunda autenticación aísla la verdadera.

### `mfkey64` — una traza completa

```text
ks2 = {Ar} ⊕ prng_successor(Nt, 64)
ks3 = {At} ⊕ prng_successor(Nt, 96)
estados = lfsr_recovery64(ks2, ks3)    # normalmente 1 único estado
rollback({At}), rollback({Ar}), rollback({Nr}), rollback(uid ⊕ Nt)
clave = get_lfsr()  → verificar contra la traza
```

`lfsr_recovery64` usa 64 bits de keystream y las tablas `S1/S2/T1/T2/C1/C2` para reducir
el espacio a un puñado de estados (habitualmente uno).

| | `mfkey32v2` | `mfkey64` |
| --- | --- | --- |
| Trazas necesarias | 2 (`{Nr},{Ar}`) | 1 completa (`Nt,{Nr},{Ar},{At}`) |
| Keystream usado | 32 bits (`Ar`) | 64 bits (`Ar` + `At`) |
| Estados candidatos | ~2¹⁶ | ~1 |
| Requisito clave | `Ar = suc⁶⁴(Nt)` | `Ar = suc⁶⁴(Nt)` y `At = suc⁹⁶(Nt)` |
| Tiempo en Python puro | ~15–20 s | ~5–6 s |

> El lab no implementa **hardnested** (Meijer & Verdult, CCS 2015). Esa variante
> necesita una clave conocida de otro sector, ~1600–2200 autenticaciones con nonces
> aleatorios y fuga por bits de paridad, y una búsqueda bitsliced de 2³⁰–2⁴⁰ estados
> en C; no es viable en Python puro y se documenta solo como contexto.

---

## 📡 PRNG débil vs. tarjeta endurecida

Los tags originales construyen `Nt` con un LFSR de 16 bits: las dos mitades del nonce
están separadas exactamente 16 pasos.

```text
Nt = swap16(x) << 16 | swap16(adv16(x, 16))
validate_prng_nonce(Nt) == True
nonce_distance(weak_nonce(x), weak_nonce(adv16(x, k))) == k
```

- **PRNG débil**: `validate_prng_nonce` lo detecta; los nonces aleatorios solo pasan el
  filtro con probabilidad ~1/65535.
- **Tarjeta endurecida** (post-2011): nonces y respuestas `Ar`/`At` aleatorias. Entonces
  `{Ar} ⊕ suc⁶⁴(Nt)` deja de ser el keystream de `Ar`, y tanto `mfkey32v2` como
  `mfkey64` fallan. La demo lo muestra con `--hardened`.
- Ojo: `mfkey32v2` **no necesita** que `Nt` sea débil; solo necesita que `Ar` se derive
  de `Nt` con el PRNG de 32 bits. La clasificación de nonces es un análisis adicional
  del modelo de tarjeta, no un requisito del ataque.

---

## ✅ Validación

| Vector | Entrada | Resultado |
| --- | --- | --- |
| ChameleonUltra | `uid=65535d33`, `key=974c262b9278`, `nt=be2b7b5d`, `nr=0b4271ba` | `ks0=ac93c1a4`, `ks1=baa3c92b`, `nr_enc=b1e1b891`, `ar=f0928568`, `ks2=dc652720`, `ar_enc=2cf7a248`, `ks3=c6f4a093` ✔ |
| PRNG ChameleonUltra | `prng_successor(2c198be4, 64)` | `cc14c013` ✔ |
| README `mfkey32v2` | `2a234f80 240bd022 ad2e1687 57e6f7e4 18a4bd3e accc1a23 6f10e401` | clave `a0a1a2a3a4a5` ✔ (coincide con el binario C oficial) |
| Trazas sintéticas | `simulate.py` con clave `a0a1a2a3a4a5` | `mfkey32v2` y `mfkey64` recuperan la clave ✔ |
| Tarjeta endurecida | `Ar`/`At` aleatorios | `mfkey32v2` no encuentra clave ✔ (comportamiento esperado) |

---

## 🧪 Tests y rendimiento

```bash
python3 -m unittest discover -s tests -v
# Ran 9 tests ... OK   (~75 s en Python 3.14)
```

- **9 tests**: vector ChameleonUltra, ida y vuelta de rollback, relación del PRNG débil,
  rechazo de nonces aleatorios, `mfkey32v2` (vector README + sintético), `mfkey64`
  (sintético + ChameleonUltra) y fallo con tarjeta endurecida.
- **Rendimiento** (Python puro, sin optimizar): `mfkey32v2` ~15–20 s por la exploración
  de tablas y ~46 000 candidatos en `lfsr_recovery32`; `mfkey64` ~5–6 s. Es una
  herramienta didáctica y de verificación, no un ataque de captura en tiempo real.

---

## 🗂️ Estructura del proyecto

```text
crypto1-lab/
├── crypto1.py          # Primitivas Crypto1: LFSR, filtro (LUT 2²⁰), word/bit, rollback, PRNG
├── recovery32.py       # Port de lfsr_recovery32 (crapto1)
├── mfkey.py            # mfkey32v2, mfkey64, lfsr_recovery64 y verificación
├── nonces.py           # PRNG débil de 16 bits, nonce_distance, validate_prng_nonce
├── simulate.py         # Simulador tarjeta/lector: trazas débiles y endurecidas
├── lab.py              # CLI: demo, mfkey32, mfkey64, sim
├── tests/
│   └── test_lab.py     # Suite unittest
├── docs/
│   └── demo.svg        # Captura estilizada de la demo
├── README.md
└── LICENSE             # GPL-3.0 (ver créditos)
```

---

## ⚠️ Alcance y limitaciones

- **Solo trazas sintéticas o propias**: el repo no incluye captura NFC/RFID, drivers,
  emuladores ni integración con hardware.
- **Solo MIFARE Classic / Crypto1**: no es un framework genérico de criptoanálisis. Los
  ataques `mfkey32`/`mfkey64` dependen de la estructura del LFSR de 48 bits y de que
  `Ar`/`At` se deriven del `Nt` mediante el PRNG; no se trasladan a AES, 3DES ni a otras
  cifras.
- **No rompe tarjetas endurecidas**: para eso haría falta hardnested u otros ataques
  fuera del alcance de este laboratorio.
- **Rendimiento didáctico**: implementación legible en Python, sin bitslicing ni C.
- **Uso responsable**: interceptar o clonar tarjetas ajenas puede ser ilegal. Este
  proyecto está pensado para estudiar criptografía y protocolos con datos de juguete.

---

## 📚 Referencias, créditos y licencia

- **Crypto1 / mfkey**: implementación original de *bla* (`crapto1`) y versión
  `mfkey32v2` de [equipter/mfkey32v2](https://github.com/equipter/mfkey32v2), ambos
  basados en [Proxmark3](https://github.com/RFIDResearchGroup/proxmark3).
- **Ataque hardnested**: C. Meijer y R. Verdult, *"Ciphertext-only Cryptanalysis on
  Hardened MIFARE Classic Cards"*, CCS 2015.
- **Vectores de prueba**: [ChameleonUltra](https://github.com/RfidResearchGroup/ChameleonUltra)
  y el README de `equipter/mfkey32v2`.
- **Licencia**: [GPL-3.0](LICENSE). `recovery32.py` y las tablas de `mfkey.py` son ports
  derivados de código GPL-3.0 de `crapto1`/`mfkey32v2`; se conservan la licencia y la
  atribución.

<div align="center">
<sub>Hecho para aprender cómo se rompe (y por qué) un cifrado de flujo de los años 90 · sin hardware, sin tarjetas, sin daño.</sub>
</div>
