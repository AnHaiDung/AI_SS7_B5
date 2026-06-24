1. Ý ĐỒ THIẾT KẾ QUY TRÌNH GIẢI MÃ VÀ KIỂM THỬ LỖI
* Quy trình giải mã: 
  - Sử dụng thuật toán đối xứng AES với chế độ ECB và cơ chế bù PKCS5Padding 
    (AES/ECB/PKCS5Padding) dựa hoàn toàn trên thư viện gốc `javax.crypto` của 
    Java 17 nhằm đảm bảo hiệu năng cao và không phụ thuộc bên ngoài.
* Chiến lược bẫy lỗi hệ thống & kịch bản "What-if":
  - Validate sớm (Fail-fast): Kiểm tra Null/Empty cho cả mật khẩu mã hóa và 
    khóa bí mật ngay khi tiếp nhận cuộc gọi hàm để chặn đứng các lỗi logic sớm.
  - Đóng gói ngoại lệ: Các ngoại lệ mã hóa cấp thấp (BadPaddingException, 
    InvalidKeyException, IllegalBlockSizeException) được bắt trọn vẹn và chuyển 
    đổi thành một ngoại lệ duy nhất mang tính định danh hệ thống: `DecryptionException`.
  - Nguyên tắc log an toàn (Safe Logging): Toàn bộ thông điệp log chỉ ghi nhận 
    hành vi hoặc định dạng lỗi (ví dụ: lỗi độ dài khóa, lỗi sai định dạng Base64). 
    Tuyệt đối KHÔNG in giá trị của chuỗi mật khẩu mã hóa (encryptedPassword) hoặc 
    khóa bí mật (secretKey) ra log để ngăn chặn triệt để nguy cơ rò rỉ dữ liệu nhạy 
    cảm (Data Leakage) qua file log của hệ thống tài chính.
* Chiến lược kiểm thử:
  - Xây dựng bộ kiểm thử JUnit 5 tự động hóa đầy đủ kịch bản chạy thành công và 
    mô phỏng chính xác 4 kịch bản lỗi "What-if" để chứng minh tính ổn định của mã nguồn.


2. NỘI DUNG PROMPT GỬI AI (CHỨA KỊCH BẢN WHAT-IF)
"Hãy đóng vai trò là một Chuyên gia Bảo mật kiêm Lập trình viên Java Senior. Tôi cần bạn thiết kế một module bảo mật giải mã cấu hình cho ứng dụng tài chính theo các yêu cầu nghiêm ngặt sau:

1. Yêu cầu Công nghệ & Chức năng:
- Ngôn ngữ áp dụng: Java 17.
- Thư viện: Chỉ sử dụng các gói mặc định như `javax.crypto`, `java.security`, và `java.util.Base64`. Không sử dụng thêm bất kỳ thư viện bên thứ ba nào khác.
- Thiết kế lớp `SecurityDecryptor` chứa phương thức: `public static String decrypt(String encryptedPassword, String secretKey)`. Thuật toán bắt buộc là AES với chế độ phối hợp `AES/ECB/PKCS5Padding`.

2. Kịch bản bẫy lỗi và Bảo mật (What-if):
- Đưa vào xử lý kịch bản: 'Chuyện gì xảy ra nếu chuỗi mật khẩu bị rỗng, sai khóa giải mã (secretKey), hoặc key bị null?'
- Yêu cầu xử lý cụ thể: Tạo một ngoại lệ runtime tùy chỉnh mang tên `DecryptionException`. Tiến hành kiểm tra dữ liệu đầu vào, nếu phát hiện rỗng hoặc null thì ném ngay ngoại lệ này. Bắt chính xác các ngoại lệ mật mã cấp thấp gồm `BadPaddingException` (khi sai khóa), `InvalidKeyException` (khi khóa sai độ dài chuẩn AES) và bọc toàn bộ chúng lại thành `DecryptionException` trước khi ném ra ngoài.
- Quy tắc ghi log an toàn: Sử dụng `java.util.logging.Logger` để ghi log hệ thống. Log cần mô tả rõ bản chất lỗi (Ví dụ: sai định dạng Base64, sai khóa, hoặc sai kích thước khóa) nhưng TUYỆT ĐỐI không được in chuỗi mật khẩu mã hóa gốc hoặc khóa giải mã gốc ra file log để tránh nguy cơ rò rỉ thông tin.

3. Đầu ra yêu cầu:
- Viết mã nguồn hoàn chỉnh cho lớp ngoại lệ `DecryptionException`.
- Viết mã nguồn hoàn chỉnh cho lớp xử lý `SecurityDecryptor`.
- Viết bộ mã nguồn kiểm thử JUnit 5 phủ đủ trường hợp thành công và tất cả các kịch bản bẫy lỗi What-if nêu trên."


3. MINH CHỨNG THỰC TẾ: LOG CHAT KẾT QUẢ TỪ AI

// LỚP NGOẠI LỆ TÙY CHỈNH: DecryptionException.java
package com.security;

public class DecryptionException extends RuntimeException {
    public DecryptionException(String message) {
        super(message);
    }

    public DecryptionException(String message, Throwable cause) {
        super(message, cause);
    }
}


// LỚP XỬ LÝ CHÍNH: SecurityDecryptor.java
package com.security;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.logging.Level;
import java.util.logging.Logger;

public class SecurityDecryptor {
    private static final Logger LOGGER = Logger.getLogger(SecurityDecryptor.class.getName());
    private static final String ALGORITHM = "AES";
    private static final String TRANSFORMATION = "AES/ECB/PKCS5Padding";

    public static String decrypt(String encryptedPassword, String secretKey) {
        // [Kịch bản What-if 1 & 2]: Kiểm tra dữ liệu đầu vào bị Null hoặc Empty rỗng
        if (encryptedPassword == null || encryptedPassword.trim().isEmpty()) {
            LOGGER.log(Level.WARNING, "Decryption failed: Encrypted password payload is null or blank.");
            throw new DecryptionException("Invalid input data: Encrypted password missing.");
        }
        if (secretKey == null || secretKey.trim().isEmpty()) {
            LOGGER.log(Level.WARNING, "Decryption failed: Provided secret key is null or blank.");
            throw new DecryptionException("Invalid input data: Secret key missing.");
        }

        try {
            // Chuyển chuỗi khóa thành mảng byte hệ thống
            byte[] keyBytes = secretKey.getBytes(StandardCharsets.UTF_8);
            SecretKeySpec secretKeySpec = new SecretKeySpec(keyBytes, ALGORITHM);
            
            // Khởi tạo thực thể mã hóa AES
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, secretKeySpec);
            
            // Giải mã chuỗi Base64 đầu vào
            byte[] encryptedBytes = Base64.getDecoder().decode(encryptedPassword);
            byte[] decryptedBytes = cipher.doFinal(encryptedBytes);
            
            return new String(decryptedBytes, StandardCharsets.UTF_8);

        } catch (IllegalArgumentException e) {
            // Bẫy lỗi khi chuỗi mật khẩu truyền vào không tuân thủ cấu trúc Base64 chuẩn
            LOGGER.log(Level.SEVERE, "Decryption failed: Input data is not a valid Base64 encoded string.");
            throw new DecryptionException("Decryption error: Malformed text structure.", e);
        } catch (javax.crypto.BadPaddingException e) {
            // [Kịch bản What-if 3]: Sai khóa giải mã dẫn tới sai lệch khối đệm dữ liệu (Padding)
            LOGGER.log(Level.SEVERE, "Decryption failed: Computational bad padding. Possible integrity breach or wrong secret key.");
            throw new DecryptionException("Decryption error: Authorization and security verification failed.", e);
        } catch (java.security.InvalidKeyException e) {
            // [Kịch bản What-if 4]: Khóa giải mã sai định dạng độ dài tiêu chuẩn của thuật toán AES
            LOGGER.log(Level.SEVERE, "Decryption failed: Key standard violation. AES requires a 16, 24, or 32-byte key.");
            throw new DecryptionException("Decryption error: Security key specification failure.", e);
        } catch (Exception e) {
            // Bắt các ngoại lệ hệ thống khác liên quan đến cấu hình mật mã nâng cao
            LOGGER.log(Level.SEVERE, "Decryption failed: Unidentified internal cryptographic anomaly occurred.");
            throw new DecryptionException("Decryption error: Internal security subsystem failure.", e);
        }
    }
}


// LỚP KIỂM THỬ ĐƠN VỊ: SecurityDecryptorTest.java (Sử dụng JUnit 5)
package com.security;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

class SecurityDecryptorTest {

    private static final String VALID_AES_KEY = "9876543210123456"; // Đủ chuẩn chuẩn 16 bytes
    private static final String ORIGINAL_PASSWORD = "DatabaseAdminPassword@2026";

    // Hàm bổ trợ sinh chuỗi mã hóa hợp lệ để phục vụ kịch bản Test thành công
    private String helperGenerateEncryptedString(String plainText, String key) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key.getBytes(StandardCharsets.UTF_8), "AES"));
        return Base64.getEncoder().encodeToString(cipher.doFinal(plainText.getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void testDecrypt_Success() throws Exception {
        String cipherText = helperGenerateEncryptedString(ORIGINAL_PASSWORD, VALID_AES_KEY);
        String decryptedResult = SecurityDecryptor.decrypt(cipherText, VALID_AES_KEY);
        assertEquals(ORIGINAL_PASSWORD, decryptedResult, "Mật khẩu giải mã thành công phải trùng khớp bản gốc.");
    }

    @Test
    void testDecrypt_WhatIf_PasswordIsNullOrEmpty() {
        // Kiểm tra kịch bản mật khẩu mã hóa đầu vào bị null
        assertThrows(DecryptionException.class, () -> {
            SecurityDecryptor.decrypt(null, VALID_AES_KEY);
        });
        // Kiểm tra kịch bản mật khẩu mã hóa đầu vào bị trống
        assertThrows(DecryptionException.class, () -> {
            SecurityDecryptor.decrypt("   ", VALID_AES_KEY);
        });
    }

    @Test
    void testDecrypt_WhatIf_SecretKeyIsNullOrEmpty() throws Exception {
        String cipherText = helperGenerateEncryptedString(ORIGINAL_PASSWORD, VALID_AES_KEY);
        // Kiểm tra kịch bản khóa bị null
        assertThrows(DecryptionException.class, () -> {
            SecurityDecryptor.decrypt(cipherText, null);
        });
        // Kiểm tra kịch bản khóa bị trống
        assertThrows(DecryptionException.class, () -> {
            SecurityDecryptor.decrypt(cipherText, "");
        });
    }

    @Test
    void testDecrypt_WhatIf_WrongSecretKey() throws Exception {
        String cipherText = helperGenerateEncryptedString(ORIGINAL_PASSWORD, VALID_AES_KEY);
        String incorrectKey = "0000000000000000"; // Đủ 16 bytes nhưng sai nội dung ký tự
        
        assertThrows(DecryptionException.class, () -> {
            SecurityDecryptor.decrypt(cipherText, incorrectKey);
        }, "Hệ thống phải chặn đứng và ném DecryptionException khi phát hiện sai khóa giải mã.");
    }

    @Test
    void testDecrypt_WhatIf_InvalidKeyLength() throws Exception {
        String cipherText = helperGenerateEncryptedString(ORIGINAL_PASSWORD, VALID_AES_KEY);
        String badLengthKey = "ShortKey123"; // Chỉ có 11 bytes, vi phạm độ dài AES
        
        assertThrows(DecryptionException.class, () -> {
            SecurityDecryptor.decrypt(cipherText, badLengthKey);
        }, "Hệ thống phải ném DecryptionException khi khóa không tuân thủ độ dài chuẩn thuật toán.");
    }
}
