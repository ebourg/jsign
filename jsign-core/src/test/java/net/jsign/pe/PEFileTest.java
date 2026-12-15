/*
 * Copyright 2012 Emmanuel Bourg
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package net.jsign.pe;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.StandardOpenOption;
import java.security.KeyStore;
import java.util.ArrayList;

import org.apache.commons.compress.utils.SeekableInMemoryByteChannel;
import org.apache.commons.io.FileUtils;
import org.bouncycastle.util.encoders.Hex;
import org.junit.Assume;
import org.junit.Test;

import net.jsign.AuthenticodeSigner;
import net.jsign.KeyStoreBuilder;
import net.jsign.WindowsReadOnlyFileLock;

import static net.jsign.DigestAlgorithm.*;
import static net.jsign.SignatureAssert.*;
import static org.junit.Assert.*;

public class PEFileTest {

    @Test
    public void testIsPEFile() throws Exception {
        assertTrue(PEFile.isPEFile(new File("target/test-classes/wineyes.exe")));
        assertFalse(PEFile.isPEFile(new File("target/test-classes/mscab/sample1.cab")));
        assertFalse(PEFile.isPEFile(new File("target")));
        assertFalse(PEFile.isPEFile(new File("target/non-existent")));
    }

    @Test
    public void testIsPEFileWithLockedFile() throws Exception {
        Assume.assumeTrue(System.getProperty("os.name").contains("Windows"));

        File srcFile = new File("target/test-classes/wineyes.exe");
        File destFile = new File("target/test-classes/wineyes-locked.exe");
        FileUtils.copyFile(srcFile, destFile);

        try (WindowsReadOnlyFileLock lock = new WindowsReadOnlyFileLock(destFile)) {
            lock.lock();
            assertTrue(PEFile.isPEFile(destFile));
        }
    }

    @Test
    public void testLoad() throws Exception {
        try (PEFile file = new PEFile(new File("target/test-classes/wineyes.exe"))) {
            assertEquals(PEFormat.PE32, file.getFormat());
            assertEquals(Subsystem.WINDOWS_GUI, file.getSubsystem());
            assertEquals(16, file.getNumberOfRvaAndSizes());
        }
    }

    @Test
    public void testLoadNonExecutable() {
        Exception e = assertThrows(IOException.class, () -> new PEFile(new File("pom.xml")));
        assertEquals("message", "DOS header signature not found", e.getMessage());
    }

    @Test
    public void testIsEFIFile() throws Exception {
        try (PEFile file = new PEFile(new File("target/test-classes/wineyes.exe"))) {
            assertFalse(file.isEFI());
        }
        try (PEFile file = new PEFile(new File("target/test-classes/fbx64.efi"))) {
            assertTrue(file.isEFI());
        }
    }

    /**
     * Attempts to open a DOS executable that isn't a Portable Executable
     */
    @Test
    public void testDosExecutable() throws Exception {
        // MORE.EXE comes from FreeDOS and is GPL licensed
        Exception e = assertThrows(IOException.class, () -> new PEFile(new File("target/test-classes/MORE.EXE")));
        if (!e.getMessage().contains("PE signature not found as expected")) {
            throw e;
        }
    }

    @Test
    public void testComputeChecksum() throws Exception {
        try (PEFile file = new PEFile(new File("target/test-classes/wineyes.exe"))) {
            assertEquals("checksum", 0x0000E7F5, file.computeChecksum());
        }
    }

    @Test
    public void testUpdateChecksum() throws Exception {
        // Expand the test file beyond the size of the buffer used in updateChecksum() (> 64K)
        File srcFile = new File("target/test-classes/wineyes.exe");
        File destFile = new File("target/test-classes/wineyes-big.exe");
        FileUtils.copyFile(srcFile, destFile);
        RandomAccessFile raf = new RandomAccessFile(destFile, "rw");
        raf.setLength(1024 * 1024 + 73);
        raf.close();

        PEFile file = new PEFile(destFile);
        file.updateChecksum();
        assertEquals("checksum", 0x0010483E, file.getCheckSum());
    }

    @Test
    public void testComputeDigest() throws Exception {
        try (PEFile file = new PEFile(new File("target/test-classes/wineyes.exe"))) {
            String sha1 = Hex.toHexString(file.computeDigest(SHA1));
            String sha256 = Hex.toHexString(file.computeDigest(SHA256.getMessageDigest()));

            assertEquals("sha1", "d27ec498912807ddfc4bec2be4f62c42814836f3", sha1);
            assertEquals("sha2", "7bb369df020cea757619e1c1d678dbca06b638f2cc45b740b5eacfc21e76b160", sha256);
        }
    }

    @Test
    public void testComputeDigestNotPadded() throws Exception {
        File testFile = new File("target/test-classes/wineyes.exe");

        assertEquals("Test file not padded", 0, testFile.length() % 8);

        File testFilePadded = new File("target/test-classes/wineyes-padded.exe");
        File testFileNotPadded = new File("target/test-classes/wineyes-notpadded.exe");
        FileUtils.copyFile(testFile, testFilePadded);
        FileUtils.copyFile(testFile, testFileNotPadded);

        try (PEFile file1 = new PEFile(testFilePadded);
             PEFile file2 = new PEFile(testFileNotPadded)) {
            file1.write(file1.channel.size(), new byte[8]);
            file2.write(file2.channel.size(), new byte[3]);

            String digestPadded = Hex.toHexString(file1.computeDigest(SHA1));
            String digestNotPadded = Hex.toHexString(file2.computeDigest(SHA1));

            assertEquals("digest", digestPadded, digestNotPadded);
        }
    }

    @Test
    public void testComputeDigestInvalidCertificateTableNegativeAddress() throws Exception {
        File srcFile = new File("target/test-classes/wineyes.exe");
        File destFile = new File("target/test-classes/wineyes-fuzzed.exe");
        FileUtils.copyFile(srcFile, destFile);

        try (PEFile file = new PEFile(destFile)) {
            DataDirectory certificateTable = file.getDataDirectory(DataDirectoryType.CERTIFICATE_TABLE);
            certificateTable.write(Integer.MIN_VALUE, 1024);
            assertThrows(IOException.class, () -> file.computeDigest(SHA1));
        }
    }

    @Test
    public void testComputeDigestInvalidCertificateTableNegativeSize() throws Exception {
        File srcFile = new File("target/test-classes/wineyes.exe");
        File destFile = new File("target/test-classes/wineyes-fuzzed.exe");
        FileUtils.copyFile(srcFile, destFile);

        try (PEFile file = new PEFile(destFile)) {
            DataDirectory certificateTable = file.getDataDirectory(DataDirectoryType.CERTIFICATE_TABLE);
            certificateTable.write(1024, Integer.MIN_VALUE);
            assertThrows(IOException.class, () -> file.computeDigest(SHA1));
        }
    }

    @Test
    public void testComputeDigestInvalidCertificateTableAfterEndOfFile() throws Exception {
        File srcFile = new File("target/test-classes/wineyes.exe");
        File destFile = new File("target/test-classes/wineyes-fuzzed.exe");
        FileUtils.copyFile(srcFile, destFile);

        try (PEFile file = new PEFile(destFile)) {
            DataDirectory certificateTable = file.getDataDirectory(DataDirectoryType.CERTIFICATE_TABLE);
            certificateTable.write(Integer.MAX_VALUE, Integer.MAX_VALUE);
            assertThrows(IOException.class, () -> file.computeDigest(SHA1));
        }
    }

    @Test
    public void testCertificateTableAfterEndOfFile() throws Exception {
        File srcFile = new File("target/test-classes/wineyes.exe");
        File destFile = new File("target/test-classes/wineyes-fuzzed.exe");
        FileUtils.copyFile(srcFile, destFile);

        try (PEFile file = new PEFile(destFile)) {
            DataDirectory certificateTable = file.getDataDirectory(DataDirectoryType.CERTIFICATE_TABLE);
            certificateTable.write(Integer.MAX_VALUE, 1024);

            assertTrue("Certificate table after the end of the file not ignored", file.getSignatures().isEmpty());
        }
    }

    @Test
    public void testCertificateTableInvalidSize() throws Exception {
        File srcFile = new File("target/test-classes/wineyes.exe");
        File destFile = new File("target/test-classes/wineyes-fuzzed.exe");
        FileUtils.copyFile(srcFile, destFile);

        try (PEFile file = new PEFile(destFile)) {
            DataDirectory certificateTable = file.getDataDirectory(DataDirectoryType.CERTIFICATE_TABLE);
            certificateTable.write(file.channel.size() - 512, Integer.MAX_VALUE);
            file.channel.position(certificateTable.getVirtualAddress());
            file.channel.write((ByteBuffer) ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(Integer.MAX_VALUE).flip());

            assertTrue("Certificate table with invalid size not ignored", file.getSignatures().isEmpty());
        }
    }

    @Test
    public void testRemoveSignature() throws Exception {
        File sourceFile = new File("target/test-classes/wineyes.exe");
        File targetFile = new File("target/test-classes/wineyes-unsigned.exe");

        FileUtils.copyFile(sourceFile, targetFile);

        KeyStore keystore = new KeyStoreBuilder().keystore("target/test-classes/keystores/keystore.jks").storepass("password").build();
        AuthenticodeSigner signer = new AuthenticodeSigner(keystore, "test", "password").withTimestamping(false);

        try (PEFile file = new PEFile(targetFile)) {
            file.setSignatures(new ArrayList<>());
            signer.sign(file);
            assertSigned(file, SHA256);
            file.setSignatures(null);
            assertNotSigned(file);
        }
    }

    @Test
    public void testLoadEFISignatures() throws Exception {
        try (PEFile file = new PEFile(new File("target/test-classes/fbx64-signed-by-sbsign.efi"))) {
            assertEquals("Number of certificate table entries", 2, file.getCertificateTable().size());
            assertEquals("Number of signatures", 2, file.getSignatures().size());
        }
    }

    @Test
    public void testComputeDigestEFIWithGap() throws Exception {
        File sourceFile = new File("target/test-classes/fbx64.efi");
        File targetFile = new File("target/test-classes/fbx64-with-gap.efi");

        FileUtils.copyFile(sourceFile, targetFile);
        shrinkFirstSection(targetFile);

        try (PEFile file = new PEFile(sourceFile)) {
            assertEquals("digest without gap", "699bc2bcaff84535042a3b3d6b3bd77da2fc9ee37c348e06afa7038c5aa802ca", Hex.toHexString(file.computeDigest(SHA256)));
        }

        try (PEFile file = new PEFile(targetFile)) {
            assertEquals("digest with gap", "ab4b9e3a224875a27a9c1a2a12507a0a346140fc0a47f977039c17a867d3a18f", Hex.toHexString(file.computeDigest(SHA256)));
        }
    }

    @Test
    public void testComputeDigestEFIWithSignature() throws Exception {
        File sourceFile = new File("target/test-classes/fbx64.efi");
        File targetFile = new File("target/test-classes/fbx64-with-gap-signed.efi");

        FileUtils.copyFile(sourceFile, targetFile);
        shrinkFirstSection(targetFile);

        KeyStore keystore = new KeyStoreBuilder().keystore("target/test-classes/keystores/keystore.p12").storepass("password").build();
        AuthenticodeSigner signer = new AuthenticodeSigner(keystore, "test", "password").withTimestamping(false);

        try (PEFile file = new PEFile(targetFile)) {
            signer.sign(file);
        }

        try (PEFile file = new PEFile(targetFile)) {
            assertSigned(file, SHA256);
            assertEquals("digest", "ab4b9e3a224875a27a9c1a2a12507a0a346140fc0a47f977039c17a867d3a18f", Hex.toHexString(file.computeDigest(SHA256)));
        }
    }

    /**
     * Reduces the size of the first section of a PE file by one byte, leaving a gap before the next section.
     */
    private void shrinkFirstSection(File file) throws IOException {
        try (FileChannel channel = FileChannel.open(file.toPath(), StandardOpenOption.READ, StandardOpenOption.WRITE)) {
            ByteBuffer headers = ByteBuffer.allocate(1024).order(ByteOrder.LITTLE_ENDIAN);
            channel.read(headers, 0);
            int peHeaderOffset = headers.getInt(0x3C);
            int sizeOfRawDataOffset = peHeaderOffset + 24 + (headers.getShort(peHeaderOffset + 20) & 0xFFFF) + 16;
            headers.putInt(sizeOfRawDataOffset, headers.getInt(sizeOfRawDataOffset) - 1);
            headers.flip();
            channel.write(headers, 0);
        }
    }

    @Test
    public void testComputeDigestEFIInvalidSizeOfHeaders() throws Exception {
        File targetFile = new File("target/test-classes/fbx64-invalid-size-of-headers.efi");
        byte[] data = FileUtils.readFileToByteArray(new File("target/test-classes/fbx64.efi"));
        ByteBuffer buffer = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        int peHeaderOffset = buffer.getInt(0x3C);
        buffer.putInt(peHeaderOffset + 84, data.length + 1); // SizeOfHeaders
        FileUtils.writeByteArrayToFile(targetFile, data);

        try (PEFile file = new PEFile(targetFile)) {
            Exception e = assertThrows(IOException.class, () -> file.computeDigest(SHA256));
            assertEquals("message", "Invalid PE file: the size of the headers exceeds the size of the file", e.getMessage());
        }
    }

    @Test
    public void testComputeDigestEFIInvalidSectionSize() throws Exception {
        File targetFile = new File("target/test-classes/fbx64-invalid-section-size.efi");
        byte[] data = FileUtils.readFileToByteArray(new File("target/test-classes/fbx64.efi"));
        ByteBuffer buffer = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        int peHeaderOffset = buffer.getInt(0x3C);
        int sectionTableOffset = peHeaderOffset + 24 + (buffer.getShort(peHeaderOffset + 20) & 0xFFFF);
        buffer.putInt(sectionTableOffset + 16, data.length); // SizeOfRawData of the first section
        FileUtils.writeByteArrayToFile(targetFile, data);

        try (PEFile file = new PEFile(targetFile)) {
            Exception e = assertThrows(IOException.class, () -> file.computeDigest(SHA256));
            assertEquals("message", "Invalid PE file: the data of a section exceeds the size of the file", e.getMessage());
        }
    }

    @Test
    public void testChannelStateOnFailure() throws Exception {
        try (SeekableByteChannel channel = new SeekableInMemoryByteChannel(new byte[1024])) {
            assertThrows(IOException.class, () -> new PEFile(channel));
            assertTrue("channel closed", channel.isOpen());
        }
    }
}
