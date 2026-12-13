"""Algorithm names exactly as VICI prints them (strongSwan 6.0.4).

vici_query.c writes `dh-group` and `ake1`..`ake7` with key_exchange_method_names,
`encr-alg` with encryption_algorithm_names and `prf-alg` with
pseudo_random_function_names. The tables are copied from
libstrongswan/crypto/key_exchange.c, crypters/crypter.c and prfs/prf.c,
without the placeholders that are not algorithms (KE_NONE, UNDEFINED,
PRF_UNDEFINED). A policy value outside these sets can never match an SA.
"""

KEY_EXCHANGE_METHODS = frozenset((
    "MODP_768", "MODP_1024", "MODP_1536", "MODP_2048", "MODP_3072", "MODP_4096",
    "MODP_6144", "MODP_8192", "ECP_256", "ECP_384", "ECP_521", "MODP_1024_160",
    "MODP_2048_224", "MODP_2048_256", "ECP_192", "ECP_224", "ECP_224_BP", "ECP_256_BP",
    "ECP_384_BP", "ECP_512_BP", "CURVE_25519", "CURVE_448", "GOST3410_256",
    "GOST3410_512", "ML_KEM_512", "ML_KEM_768", "ML_KEM_1024", "MODP_NULL",
    "MODP_CUSTOM",
))

ENCRYPTION_ALGORITHMS = frozenset((
    "DES_IV64", "DES_CBC", "3DES_CBC", "RC5_CBC", "IDEA_CBC", "CAST_CBC",
    "BLOWFISH_CBC", "3IDEA", "DES_IV32", "NULL", "AES_CBC", "AES_CTR", "AES_CCM_8",
    "AES_CCM_12", "AES_CCM_16", "AES_GCM_8", "AES_GCM_12", "AES_GCM_16",
    "NULL_AES_GMAC", "CAMELLIA_CBC", "CAMELLIA_CTR", "CAMELLIA_CCM_8",
    "CAMELLIA_CCM_12", "CAMELLIA_CCM_16", "CHACHA20_POLY1305", "DES_ECB",
    "SERPENT_CBC", "TWOFISH_CBC", "RC2_CBC", "AES_ECB", "AES_CFB",
))

PRF_ALGORITHMS = frozenset((
    "PRF_FIPS_SHA1_160", "PRF_FIPS_DES", "PRF_KEYED_SHA1", "PRF_CAMELLIA128_XCBC",
    "PRF_HMAC_MD5", "PRF_HMAC_SHA1", "PRF_HMAC_TIGER", "PRF_AES128_XCBC",
    "PRF_HMAC_SHA2_256", "PRF_HMAC_SHA2_384", "PRF_HMAC_SHA2_512", "PRF_AES128_CMAC",
))
