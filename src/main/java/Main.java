import org.apache.poi.poifs.crypt.Decryptor;
import org.apache.poi.poifs.crypt.EncryptionInfo;
import org.apache.poi.poifs.filesystem.POIFSFileSystem;

import java.io.File;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.concurrent.*;

public class Main {
    
    // Performance tuning parameters
    private static final int DEFAULT_BATCH_SIZE = 5000;  // Generate passwords in batches
    private static final int MAX_BATCH_SIZE = 5000;      // Maximum batch size to prevent memory issues
    private static final int MIN_BATCH_SIZE = 100;       // Minimum batch size for efficiency
    private static final int QUEUE_CAPACITY_MULTIPLIER = 4;  // Queue size relative to thread count
    
    // Adaptive batch sizing based on password length
    private static int getOptimalBatchSize(int passwordLength, char[] charset) {
        // Adjust batch size based on the complexity of password space
        int charsetSize = charset.length;
        long totalPasswords = (long) Math.pow(charsetSize, passwordLength);
        
        // For smaller password spaces, use smaller batches
        if (totalPasswords < 10000) {
            return Math.max(MIN_BATCH_SIZE, (int) totalPasswords / 10);
        }
        
        // For larger spaces, use larger batches but cap at MAX_BATCH_SIZE
        int optimalSize = Math.min(DEFAULT_BATCH_SIZE * passwordLength, MAX_BATCH_SIZE);
        return Math.max(MIN_BATCH_SIZE, optimalSize);
    }
    
    // Memory-efficient password iterator that generates passwords on-demand
    static class PasswordIterator implements Iterator<String> {
        private final char[] charset;
        private final int length;
        private final int[] indices;
        private boolean hasNext;
        
        public PasswordIterator(char[] charset, int length) {
            this.charset = charset;
            this.length = length;
            this.indices = new int[length];
            this.hasNext = length > 0;
        }
        
        @Override
        public boolean hasNext() {
            return hasNext;
        }
        
        @Override
        public String next() {
            if (!hasNext) {
                throw new IllegalStateException("No more passwords");
            }
            
            // Build current password using char array for better performance
            char[] password = new char[length];
            for (int i = 0; i < length; i++) {
                password[i] = charset[indices[i]];
            }
            
            // Advance to next combination
            advance();
            
            return new String(password);
        }
        
        private void advance() {
            // Increment indices like an odometer
            int pos = length - 1;
            while (pos >= 0) {
                indices[pos]++;
                if (indices[pos] < charset.length) {
                    break; // No carry needed
                }
                indices[pos] = 0; // Reset and carry
                pos--;
            }
            
            // If we've carried past the first position, we're done
            if (pos < 0) {
                hasNext = false;
            }
        }
    }
    
    // Batch password generator for improved performance
    static class BatchPasswordIterator {
        private final PasswordIterator iterator;
        private final int batchSize;
        
        public BatchPasswordIterator(char[] charset, int length, int batchSize) {
            this.iterator = new PasswordIterator(charset, length);
            this.batchSize = batchSize;
        }
        
        public List<String> nextBatch() {
            List<String> batch = new ArrayList<>(batchSize);
            int count = 0;
            
            while (iterator.hasNext() && count < batchSize) {
                batch.add(iterator.next());
                count++;
            }
            
            return batch.isEmpty() ? null : batch;
        }
        
        public boolean hasNext() {
            return iterator.hasNext();
        }
    }
    public static void main(String[] args) {
        String fileToCrack = (args.length > 0 && args[1] != null) ? args[1] : "input.xlsx";
        final File inputFile = new File(fileToCrack);
        System.out.println("Cracking password for file: " + inputFile.getName());
        String crackedPassword = crackPassword(inputFile);
        System.out.println("Password found: " + crackedPassword);
    }

    public static String crackPassword(File inputFile) {
        char[] charSet = crackingCharacterSet();

        // Performance-tuned parameters
        final int minPasswordLength = 3;
        final int maxPasswordLength = 10;

        // Optimized thread pool
        int threadCount = Math.max(2, Runtime.getRuntime().availableProcessors() - 1);
        ExecutorService threadPoolExecutor = new ThreadPoolExecutor(
            threadCount, threadCount, 0L, TimeUnit.MILLISECONDS, 
            new LinkedBlockingQueue<>(),
            new ThreadFactory() {
                private int counter = 0;
                public Thread newThread(Runnable r) {
                    Thread t = new Thread(r, "PasswordCracker-" + counter++);
                    t.setDaemon(true);
                    return t;
                }
            }
        );
        
        CompletableFuture<String> cf = new CompletableFuture<>();
        // Larger queue for batches to reduce contention
        BlockingQueue<List<String>> passwordBatchQueue = new LinkedBlockingQueue<>(threadCount * QUEUE_CAPACITY_MULTIPLIER);

        // Optimized runnables
        final Decryptor excelDecryptor = getDecryptor(inputFile);
        Runnable producer = batchPasswordProvider(charSet, passwordBatchQueue, minPasswordLength, maxPasswordLength);
        Runnable consumer = batchPasswordCracker(cf, passwordBatchQueue, excelDecryptor);

        // Start one producer and multiple consumers
        executeRunnableDesiredTimes(1, threadPoolExecutor, producer);
        executeRunnableDesiredTimes(threadCount - 1, threadPoolExecutor, consumer);

        String result = crackPassword(threadPoolExecutor, cf);
        return result;
    }

    private static char[] crackingCharacterSet() {
        // Character set for cracking - using char[] to reduce memory overhead
        StringBuilder chars = new StringBuilder();
        // ASCII printable characters
        for (int i = 32; i < 127; i++) {
            chars.append((char) i);
        }

        return chars.toString().toCharArray();
    }

    private static String crackPassword(ExecutorService service, CompletableFuture<String> cf) {
        String result = "";
        try {
            Instant start = Instant.now();
            result = cf.get();
            Instant finish = Instant.now();
            long timeElapsed = Duration.between(start, finish).toSeconds();
            System.out.println("Total time elapsed: " + timeElapsed + "s");
            service.shutdownNow();
        } catch (InterruptedException | ExecutionException e) {
            e.printStackTrace();
        }
        return result;
    }

    private static void executeRunnableDesiredTimes(int times, ExecutorService service, Runnable runnable) {
        for (int i = 0; i < times; ++i) {
            service.execute(runnable);
        }
    }

    private static Runnable batchPasswordProvider(char[] charSet, BlockingQueue<List<String>> passwordBatchQueue, 
                                                  int minLen, int maxLen) {
        return () -> {
            System.out.println("Starting optimized batch password generation");
            long totalPasswordsGenerated = 0;
            Instant startTime = Instant.now();
            
            generatorLoop:
            for (int length = minLen; length <= maxLen; length++) {
                int batchSize = getOptimalBatchSize(length, charSet);
                System.out.printf("Generating passwords of length %d (batch size: %d)%n", length, batchSize);
                
                BatchPasswordIterator batchIterator = new BatchPasswordIterator(charSet, length, batchSize);
                
                while (batchIterator.hasNext()) {
                    try {
                        List<String> batch = batchIterator.nextBatch();
                        if (batch != null && !batch.isEmpty()) {
                            totalPasswordsGenerated += batch.size();
                            if (!passwordBatchQueue.offer(batch, 12, TimeUnit.HOURS)) {
                                break generatorLoop;
                            }
                        }
                    } catch (InterruptedException ignored) {
                        break generatorLoop;
                    }
                }
            }
            
            long timeElapsed = Duration.between(startTime, Instant.now()).toMillis();
            System.out.printf("Password generation completed: %d passwords in %d ms (%.2f passwords/sec)%n", 
                             totalPasswordsGenerated, timeElapsed, 
                             totalPasswordsGenerated * 1000.0 / Math.max(1, timeElapsed));
        };
    }

    private static Runnable batchPasswordCracker(CompletableFuture<String> cf, BlockingQueue<List<String>> passwordBatchQueue, 
                                                  Decryptor excelDecryptor) {
        return () -> {
            // Pre-allocate StringBuilder objects for better performance
            StringBuilder sb1 = new StringBuilder();
            StringBuilder sb2 = new StringBuilder();
            StringBuilder sb3 = new StringBuilder();
            StringBuilder sb4 = new StringBuilder();
            
            while (!Thread.interrupted()) {
                try {
                    List<String> passwordBatch = passwordBatchQueue.take();
                    
                    for (String basePassword : passwordBatch) {
                        // Create password variants using pre-allocated StringBuilders
                        String[] variants = createPasswordVariants(basePassword, sb1, sb2, sb3, sb4);
                        
                        for (String variant : variants) {
                            print("Testing password: " + variant);
                            if (excelDecryptor.verifyPassword(variant)) {
                                cf.complete(variant);
                                return;
                            }
                        }
                    }
                } catch (InterruptedException | GeneralSecurityException ignored) {
                    break;
                }
            }
        };
    }
    
    // Optimized password variant creation using reusable StringBuilder objects
    private static String[] createPasswordVariants(String basePassword, StringBuilder sb1, StringBuilder sb2, 
                                                   StringBuilder sb3, StringBuilder sb4) {
        // Clear and reuse StringBuilders to avoid object allocation
        sb1.setLength(0);
        sb2.setLength(0);
        sb3.setLength(0);
        sb4.setLength(0);
        
        return new String[] {
            basePassword
        };
    }

    private static Decryptor getDecryptor(File inputFile) {
        POIFSFileSystem fileSystem;
        EncryptionInfo info;
        Decryptor decryptor = null;

        try {
            fileSystem = new POIFSFileSystem(inputFile);
            info = new EncryptionInfo(fileSystem);
            decryptor = Decryptor.getInstance(info);
        } catch (IOException e) {
            e.printStackTrace();
        }

        Decryptor finalDecryptor = decryptor;
        return finalDecryptor;
    }



    static void print(Object output) {
        String formattedTime = DateTimeFormatter.ofPattern("MM-dd HH:mm:ss.SSSSSSS")
                .withZone(ZoneId.systemDefault())
                .format(Instant.now());
        System.out.printf("%s: %ss - %s%n", formattedTime, Thread.currentThread().getName(), output);
    }
}
