#include <unistd.h>
#include <string.h>
#include <stdarg.h>



typedef unsigned char uchar;
typedef unsigned int uint;

const char kcAlpha[]="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789~!@#$%^&*()_+|`-={}[]:;'<>?,./\\"  ;

uchar * ht_reform_string(uchar *buffer,int len,...)

{
  int *local_18;
  uint local_14;
  int local_8 [2];
  va_list ap;
  va_start(ap, len);
  
  if (buffer == (uchar *)0x0) {
    buffer = (uchar *)0x0;
  }
  else {
    local_18 = local_8;
    for (local_14 = 0; local_14 < (uint)len; local_14 = local_14 + 1) {
      buffer[local_14] = kcAlpha[va_arg(ap, int)];
      //buffer[local_14] = kcAlpha[*local_18];
      local_18 = local_18 + 1;
    }
    buffer[len] = '\0';
  }
  return buffer;
}
#if 0
#include <openssl/aes.h>
#include <string.h>
#include <stdio.h>

int aes128_cbc_decrypt(int len, uint8_t* ciphertext, uint8_t* plaintext, uint8_t* key, uint8_t* iv) {
    AES_KEY aes_key;
    //int len = 0x40;  // 64 bytes

    // Set decryption key
    AES_set_decrypt_key(key, 128, &aes_key);

    // CBC decrypt (in-place OK for 64 bytes)
    AES_cbc_encrypt(ciphertext, plaintext, len, &aes_key, iv, AES_DECRYPT);

    return 0;
}
#else
#include <CommonCrypto/CommonCryptor.h>
#include <string.h>
#include <stdio.h>

int aes128_cbc_decrypt(int len, uint8_t* ciphertext, uint8_t* plaintext, uint8_t* key, uint8_t* iv) {
    CCCryptorRef cryptor;
    size_t dataOutMoved;
    //int len = 0x40;  // 64 bytes
    

    CCCryptorStatus status = CCCrypt(kCCDecrypt, 
                                   kCCAlgorithmAES128, 
                                   0,
                                   key, kCCKeySizeAES128,
                                   iv,
                                   ciphertext, len,
                                   plaintext, len,
                                   &dataOutMoved);
    
    if ( status != kCCSuccess )
	fprintf(stderr,"%s: Out-Size: %ld\n",(status == kCCSuccess) ? "OK":"BAD",dataOutMoved);
    return (status == kCCSuccess) ? 0 : -1;
}

#endif

int main(int argc,char *argv[])
{
    uint8_t key[0x10];

    memset(key ,0,sizeof(key));
    ht_reform_string(key,0xc,7,0x1f,0x1f,0x18,8,5,0x13,0x46,0x15,0x36,0x41,0x45);

    // uint8_t key[16] = "hWWshfm6paQE\x00\x00\x00\x00";  // Your 12-byte + 4 nulls
    uint8_t iv[16] = {0};  // Zero IV (common in embedded)

    uint8_t ciphertext[64];  // Your encrypted data
    uint8_t plaintext[64];
    while(read(0,ciphertext,sizeof(ciphertext)) == sizeof(ciphertext)) {
	aes128_cbc_decrypt(sizeof(ciphertext),ciphertext, plaintext, key, iv);
	write(1,plaintext,sizeof(plaintext));
    }

    //fprintf(stderr,"Decrypted: %.64s\n", plaintext);
    return 0;
}


