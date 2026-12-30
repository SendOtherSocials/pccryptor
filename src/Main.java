import org.jetbrains.annotations.NotNull;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.function.IntConsumer;

// Объявление главного класса приложения:
public class Main {
    // Задание режима работы программы:
    private static final String MODE = "auto"; // "encrypt" | "decrypt" | "auto"
    // Задание входной директории с нормализацией пути:
    private static final Path IN_DIR = Paths.get("C:\\in").toAbsolutePath().normalize();
    // Задание выходной директории с нормализацией пути:
    private static final Path OUT_DIR = Paths.get("C:\\out").toAbsolutePath().normalize();
    // Задание пароля для KDF и шифрования:
    private static final char[] PASSWORD = "1".toCharArray();
    // Задание длины соли в байтах:
    private static final int SALT_LEN = 32;

    // Точка входа в программу:
    public static void main(String[] args) throws Exception {
        // Проверка существования входной директории:
        if (!Files.isDirectory(IN_DIR)) {
            // Генерация ошибки при отсутствии входной директории:
            throw new IllegalArgumentException("Input dir not found: " + IN_DIR);
        }
        // Проверка конфликтного случая, когда выходной путь существует и не является папкой:
        if (Files.exists(OUT_DIR) && !Files.isDirectory(OUT_DIR)) {
            // Генерация ошибки при неверном типе выходного пути:
            throw new IllegalArgumentException("Output is not a dir: " + OUT_DIR);
        }
        // Создание выходной директории при необходимости:
        Files.createDirectories(OUT_DIR);
        // Начало защищённого блока с гарантированной очисткой пароля:
        try {
            // Нормализация режима для надёжного сравнения:
            String mode = MODE.trim().toLowerCase();
            // Выбор ветки выполнения по режиму:
            switch (mode) {
                // Обработка режима шифрования:
                case "encrypt":
                    // Запуск параллельного шифрования директории:
                    encryptDirectoryParallel(IN_DIR, OUT_DIR, PASSWORD);
                    // Завершение ветки режима шифрования:
                    break;
                // Обработка режима расшифрования:
                case "decrypt":
                    // Запуск параллельного расшифрования директории:
                    decryptDirectoryParallel(IN_DIR, OUT_DIR, PASSWORD);
                    // Завершение ветки режима расшифрования:
                    break;
                // Обработка автоматического определения по сигнатуре:
                case "auto":
                    // Запуск параллельной обработки с авто-выбором encrypt/decrypt:
                    processDirectoryAutoParallel(IN_DIR, OUT_DIR, PASSWORD);
                    // Завершение ветки режима auto:
                    break;
                // Обработка неизвестного режима:
                default:
                    // Генерация ошибки при неизвестном значении режима:
                    throw new IllegalArgumentException("Unknown mode: " + MODE);
            }
            // Начало блока гарантированной финализации:
        } finally {
            // Затирание пароля в памяти после завершения работы:
            SecureWipeUtil.wipe(PASSWORD);
        }
    }

    @SuppressWarnings({"ImplicitNumericConversion", "SameParameterValue", "resource"})
    // Объявление метода автоматической параллельной обработки директории:
    private static void processDirectoryAutoParallel(
            // Объявление параметра входной директории:
            Path inDir,
            // Объявление параметра выходной директории:
            Path outDir,
            // Объявление параметра пароля для шифрования и дешифрования:
            char[] password
            // Объявление пробрасываемых исключений ввода-вывода и прерывания:
    ) throws IOException, InterruptedException {
        // Проверка, что входная и выходная директории не совпадают:
        if (inDir.equals(outDir)) {
            // Выброс исключения при совпадении директорий во избежание перезаписи:
            throw new IllegalArgumentException("inDir и outDir не должны совпадать (иначе перезапишете файлы).");
        }
        // Вычисление количества потоков на основе доступных процессоров:
        int threads = Math.max(1, Runtime.getRuntime().availableProcessors());
        // Создание пула потоков фиксированного размера:
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        // Объявление переменной для хранения количества файлов:
        long fileCount;
        // Открытие потока обхода файловой структуры для подсчёта файлов:
        try (var s = Files.walk(inDir)) {
            // Подсчёт количества обычных файлов во входной директории:
            fileCount = s.filter(Files::isRegularFile).count();
        }
        // Создание списка Future с предварительной ёмкостью под количество задач:
        List<Future<?>> futures = new ArrayList<>((int) Math.min(Integer.MAX_VALUE, fileCount));
        // Начало защищённого блока с гарантированным закрытием пула:
        try {
            // Обход дерева файлов с пользовательским обработчиком файлов:
            Files.walkFileTree(inDir, new SimpleFileVisitor<>() {
                // Переопределение обработки каждого найденного файла:
                @Override
                // Объявление ненулевого результата и ненулевых параметров visitFile:
                public @NotNull FileVisitResult visitFile(@NotNull Path file, @NotNull BasicFileAttributes attrs) throws IOException {
                    // Пропуск не-обычных файлов:
                    if (!attrs.isRegularFile()) return FileVisitResult.CONTINUE;

                    // Вычисление относительного пути файла от корня входной директории:
                    Path rel = inDir.relativize(file);
                    // Формирование пути выходного файла с сохранением имени и расширения:
                    Path outFile = outDir.resolve(rel);
                    // Создание родительских директорий для выходного файла:
                    Files.createDirectories(outFile.getParent());

                    // Постановка задачи обработки файла в пул потоков:
                    futures.add(pool.submit(() -> {
                        // Начало выполнения задачи с обработкой исключений:
                        try {
                            // Проверка подписи для выбора дешифрования или шифрования:
                            if (hasTfs1Signature(file)) {
                                // Логирование автоматического выбора дешифрования:
                                System.out.println("Auto: decrypt -> " + rel);
                                // Запуск дешифрования одного файла:
                                decryptOneFile(file, outFile, password);
                            } else {
                                // Логирование автоматического выбора шифрования:
                                System.out.println("Auto: encrypt -> " + rel);
                                // Запуск шифрования одного файла:
                                encryptOneFile(file, outFile, password);
                            }
                            // Логирование успешного завершения обработки файла:
                            System.out.println("OK  : " + rel);
                        } catch (Exception e) {
                            // Логирование ошибки обработки файла:
                            System.out.println("FAIL: " + rel + " -> " + e.getMessage());
                            // Проброс ошибки через RuntimeException для Future.get:
                            throw new RuntimeException(e);
                        }
                        // Возврат null для завершения Runnable-задачи:
                        return null;
                    }));
                    // Продолжение обхода дерева файлов:
                    return FileVisitResult.CONTINUE;
                }
            });
            // Ожидание завершения всех поставленных задач:
            for (Future<?> f : futures) {
                // Получение результата задачи с обработкой ошибок выполнения:
                try {
                    f.get();
                } catch (ExecutionException e) {
                    // Оборачивание причины ошибки выполнения в RuntimeException:
                    throw new RuntimeException("Auto failed", e);
                }
            }
        } finally {
            // Немедленное завершение пула потоков и попытка прервать активные задачи:
            pool.shutdownNow();
        }
    }

    // Кэширование длины сигнатуры для повторного использования:
    private static final int SIG_LEN = StreamEncryptor.ENCRYPTED_FILE_SIGNATURE.length;

    // Проверка наличия сигнатуры TFS1 в начале файла:
    private static boolean hasTfs1Signature(Path file) {
        // Выделение буфера под байты сигнатуры:
        byte[] sig = new byte[SIG_LEN];
        // Открытие входного потока для чтения файла с буферизацией:
        try (InputStream in = new BufferedInputStream(Files.newInputStream(file))) {
            // Инициализация смещения для дочитывания сигнатуры целиком:
            int off = 0;
            // Чтение до тех пор, пока не будет получено SIG_LEN байт:
            while (off < SIG_LEN) {
                // Чтение очередной порции байтов сигнатуры:
                int r = in.read(sig, off, SIG_LEN - off);
                // Возврат false при преждевременном конце файла:
                if (r < 0) return false;
                // Увеличение смещения на количество прочитанных байтов:
                off += r;
            }
            // Сравнение прочитанных байтов с эталонной сигнатурой:
            return Arrays.equals(sig, StreamEncryptor.ENCRYPTED_FILE_SIGNATURE);
        } catch (IOException e) {
            // Возврат false при любой ошибке чтения файла:
            return false;
        }
    }

    // ======= ШИФРОВАНИЕ ПАПКИ =======
    @SuppressWarnings({"SameParameterValue", "ImplicitNumericConversion", "resource"})
    // Объявление метода параллельного шифрования директории:
    private static void encryptDirectoryParallel(Path inDir, Path outDir, char[] password) throws IOException, InterruptedException {
        // Вычисление количества потоков на основе доступных процессоров:
        int threads = Math.max(1, Runtime.getRuntime().availableProcessors());
        // Создание пула потоков фиксированного размера:
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        // Объявление переменной для хранения количества файлов:
        long fileCount;
        // Открытие потока обхода файловой структуры для подсчёта файлов:
        try (var s = Files.walk(inDir)) {
            // Подсчёт количества обычных файлов во входной директории:
            fileCount = s.filter(Files::isRegularFile).count();
        }
        // Создание списка Future с предварительной ёмкостью под количество задач:
        List<Future<?>> futures = new ArrayList<>((int) Math.min(Integer.MAX_VALUE, fileCount));
        // Начало защищённого блока с гарантированным закрытием пула:
        try {
            // Обход дерева файлов с пользовательским обработчиком файлов:
            Files.walkFileTree(inDir, new SimpleFileVisitor<>() {
                // Переопределение обработки каждого найденного файла:
                @Override
                // Объявление ненулевого результата и ненулевых параметров visitFile:
                public @NotNull FileVisitResult visitFile(@NotNull Path file, @NotNull BasicFileAttributes attrs) throws IOException {
                    // Пропуск не-обычных файлов:
                    if (!attrs.isRegularFile()) return FileVisitResult.CONTINUE;
                    // Вычисление относительного пути файла от корня входной директории:
                    Path rel = inDir.relativize(file);
                    // Формирование пути выходного файла с сохранением имени и расширения:
                    Path outFile = outDir.resolve(rel);
                    // Создание родительских директорий для выходного файла:
                    Files.createDirectories(outFile.getParent());
                    // Постановка задачи шифрования файла в пул потоков:
                    futures.add(pool.submit(() -> {
                        // Логирование начала шифрования файла:
                        System.out.println("Encrypt: " + rel);
                        // Начало выполнения задачи с обработкой исключений:
                        try {
                            // Запуск шифрования одного файла:
                            encryptOneFile(file, outFile, password);
                            // Логирование успешного завершения шифрования файла:
                            System.out.println("OK    : " + rel);
                        } catch (Exception e) {
                            // Логирование ошибки шифрования файла:
                            System.out.println("FAIL  : " + rel + " -> " + e.getMessage());
                            // Проброс ошибки через RuntimeException для Future.get:
                            throw new RuntimeException(e);
                        }
                        // Возврат null для завершения задачи:
                        return null;
                    }));
                    // Продолжение обхода дерева файлов:
                    return FileVisitResult.CONTINUE;
                }
            });

            // Ожидание завершения всех поставленных задач:
            for (Future<?> f : futures) {
                // Получение результата задачи с обработкой ошибок выполнения:
                try {
                    f.get();
                } catch (ExecutionException e) {
                    // Оборачивание ошибки выполнения в RuntimeException без потери стека:
                    throw new RuntimeException("Encrypt failed", e);
                }
            }
        } finally {
            // Немедленное завершение пула потоков и попытка прервать активные задачи:
            pool.shutdownNow();
        }
    }

    // ======= ДЕШИФРОВАНИЕ ПАПКИ =======
    @SuppressWarnings({"resource", "SameParameterValue", "ImplicitNumericConversion"})
    // Объявление метода параллельного дешифрования директории:
    private static void decryptDirectoryParallel(Path inDir, Path outDir, char[] password) throws IOException, InterruptedException {
        // Вычисление количества потоков на основе доступных процессоров:
        int threads = Math.max(1, Runtime.getRuntime().availableProcessors());
        // Создание пула потоков фиксированного размера:
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        // Объявление переменной для хранения количества файлов:
        long fileCount;
        // Открытие потока обхода файловой структуры для подсчёта файлов:
        try (var s = Files.walk(inDir)) {
            // Подсчёт количества обычных файлов во входной директории:
            fileCount = s.filter(Files::isRegularFile).count();
        }
        // Создание списка Future с предварительной ёмкостью под количество задач:
        List<Future<?>> futures = new ArrayList<>((int) Math.min(Integer.MAX_VALUE, fileCount));
        // Начало защищённого блока с гарантированным закрытием пула:
        try {
            // Обход дерева файлов с пользовательским обработчиком файлов:
            Files.walkFileTree(inDir, new SimpleFileVisitor<>() {
                // Переопределение обработки каждого найденного файла:
                @Override
                // Объявление ненулевого результата и ненулевых параметров visitFile:
                public @NotNull FileVisitResult visitFile(@NotNull Path file, @NotNull BasicFileAttributes attrs) throws IOException {
                    // Пропуск не-обычных файлов:
                    if (!attrs.isRegularFile()) return FileVisitResult.CONTINUE;
                    // Вычисление относительного пути файла от корня входной директории:
                    Path rel = inDir.relativize(file);
                    // Формирование пути выходного файла с сохранением имени и расширения:
                    Path outFile = outDir.resolve(rel);
                    // Создание родительских директорий для выходного файла:
                    Files.createDirectories(outFile.getParent());
                    // Постановка задачи дешифрования файла в пул потоков:
                    futures.add(pool.submit(() -> {
                        // Логирование начала дешифрования файла:
                        System.out.println("Decrypt: " + rel);
                        // Начало выполнения задачи с обработкой исключений:
                        try {
                            // Запуск дешифрования одного файла:
                            decryptOneFile(file, outFile, password);
                            // Логирование успешного завершения дешифрования файла:
                            System.out.println("OK    : " + rel);
                        } catch (Exception e) {
                            // Логирование ошибки дешифрования файла:
                            System.out.println("FAIL  : " + rel + " -> " + e.getMessage());
                            // Проброс ошибки через RuntimeException для Future.get:
                            throw new RuntimeException(e);
                        }
                        // Возврат null для завершения задачи:
                        return null;
                    }));
                    // Продолжение обхода дерева файлов:
                    return FileVisitResult.CONTINUE;
                }
            });
            // Ожидание завершения всех поставленных задач:
            for (Future<?> f : futures) {
                // Получение результата задачи с обработкой ошибок выполнения:
                try {
                    f.get();
                } catch (ExecutionException e) {
                    // Оборачивание ошибки выполнения в RuntimeException без потери стека:
                    throw new RuntimeException("Decrypt failed", e);
                }
            }
        } finally {
            // Немедленное завершение пула потоков и попытка прервать активные задачи:
            pool.shutdownNow();
        }
    }

    // ======= ФАЙЛОВЫЙ ФОРМАТ =======
    // [4]  signature "TFS1"
    // [32] salt
    // [8]  originalSize (long, BE)
    // [..] ciphertext blocks (128 bytes each)

    // Объявление метода шифрования одного файла:
    private static void encryptOneFile(Path inFile, Path outFile, char[] password) throws Exception {
        // Получение исходного размера входного файла:
        long originalSize = Files.size(inFile);
        // Выделение массива под соль:
        byte[] salt = new byte[SALT_LEN];
        // Заполнение соли криптографически стойкими случайными байтами:
        new SecureRandom().nextBytes(salt);
        // Объявление временного массива байтов пароля:
        byte[] passwordBytes = null;
        // Объявление массива байтов производного ключа:
        byte[] keyBytes = null;
        // Открытие потоков ввода и вывода с буферизацией и обёрткой DataOutputStream:
        try (InputStream is = new BufferedInputStream(Files.newInputStream(inFile));
             // Открытие выходного потока с перезаписью файла:
             OutputStream os0 = new BufferedOutputStream(Files.newOutputStream(outFile,
                     StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING));
             // Обёртка выходного потока для записи примитивов:
             DataOutputStream dos = new DataOutputStream(os0)) {
            // Запись сигнатуры формата в начало выходного файла:
            dos.write(StreamEncryptor.ENCRYPTED_FILE_SIGNATURE);
            // Запись соли в заголовок выходного файла:
            dos.write(salt);
            // Запись исходного размера данных для удаления паддинга при дешифровании:
            dos.writeLong(originalSize);
            // Принудительная запись заголовка в файл до записи шифртекста:
            dos.flush();
            // Преобразование пароля в байты в заданной кодировке:
            passwordBytes = SecureWipeUtil.encodeCharsToBytesSecure(password, StandardCharsets.UTF_8, false, 1);
            // Получение ключа Threefish из пароля и соли через KDF:
            keyBytes = ThreefishKDF.deriveForThreefishFromPassword(passwordBytes, salt);
            // Создание колбэка для отображения прогресса в консоли:
            IntConsumer progress = p -> {
                // Печать прогресса в процентах в той же строке:
                System.out.print("\r  " + p + "%");
                // Завершение строки при достижении 100 процентов:
                if (p >= 100) System.out.print("\r  100%\n");
            };
            // Запуск потокового шифрования полезных данных в тот же выходной поток:
            StreamEncryptor.encryptStream(is, os0, keyBytes, originalSize, progress);
        } finally {
            // Очистка соли в памяти:
            SecureWipeUtil.wipe(salt);
            // Очистка байтов пароля в памяти:
            SecureWipeUtil.wipe(passwordBytes);
            // Очистка производного ключа в памяти:
            SecureWipeUtil.wipe(keyBytes);
        }
    }

    // Объявление метода дешифрования одного файла:
    private static void decryptOneFile(Path inFile, Path outFile, char[] password) throws Exception {
        // Выделение буфера под сигнатуру формата:
        byte[] signature = new byte[StreamEncryptor.ENCRYPTED_FILE_SIGNATURE.length];
        // Выделение буфера под соль:
        byte[] salt = new byte[SALT_LEN];
        // Объявление временного массива байтов пароля:
        byte[] passwordBytes = null;
        // Объявление массива байтов производного ключа:
        byte[] keyBytes = null;
        // Открытие потоков ввода и вывода с буферизацией:
        try (InputStream is0 = new BufferedInputStream(Files.newInputStream(inFile));
             // Открытие выходного потока с перезаписью файла:
             OutputStream os = new BufferedOutputStream(Files.newOutputStream(outFile,
                     StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING))) {
            // Обёртка входного потока для чтения примитивов:
            DataInputStream is = new DataInputStream(is0);
            // Чтение сигнатуры формата из начала файла:
            is.readFully(signature);
            // Проверка совпадения сигнатуры с ожидаемой:
            if (!Arrays.equals(signature, StreamEncryptor.ENCRYPTED_FILE_SIGNATURE)) {
                // Выброс исключения при неподходящей сигнатуре:
                throw new IOException("Bad signature: not TFS1");
            }
            // Чтение соли из заголовка:
            is.readFully(salt);
            // Чтение исходного размера полезных данных:
            long originalSize = is.readLong();
            // Проверка корректности исходного размера:
            if (originalSize < 0L) throw new IOException("Bad originalSize: " + originalSize);
            // Преобразование пароля в байты в заданной кодировке:
            passwordBytes = SecureWipeUtil.encodeCharsToBytesSecure(password, StandardCharsets.UTF_8, false, 1);
            // Получение ключа Threefish из пароля и соли через KDF:
            keyBytes = ThreefishKDF.deriveForThreefishFromPassword(passwordBytes, salt);
            // Создание колбэка для отображения прогресса в консоли:
            IntConsumer progress = p -> {
                // Печать прогресса в процентах в той же строке:
                System.out.print("\r  " + p + "%");
                // Завершение строки при достижении 100 процентов:
                if (p >= 100) System.out.print("\r  100%\n");
            };
            // Запуск потоковой расшифровки с ограничением по originalSize для удаления паддинга:
            StreamEncryptor.decryptStream(is, os, keyBytes, originalSize, progress);
        } finally {
            // Очистка буфера сигнатуры в памяти:
            SecureWipeUtil.wipe(signature);
            // Очистка соли в памяти:
            SecureWipeUtil.wipe(salt);
            // Очистка байтов пароля в памяти:
            SecureWipeUtil.wipe(passwordBytes);
            // Очистка производного ключа в памяти:
            SecureWipeUtil.wipe(keyBytes);
        }
    }
}