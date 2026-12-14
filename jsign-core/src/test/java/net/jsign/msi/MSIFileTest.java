/*
 * Copyright 2019 Emmanuel Bourg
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

package net.jsign.msi;

import java.io.ByteArrayInputStream;
import java.io.File;

import org.apache.commons.io.FileUtils;
import org.apache.poi.poifs.filesystem.DirectoryEntry;
import org.apache.poi.poifs.filesystem.POIFSFileSystem;
import org.bouncycastle.util.encoders.Hex;
import org.junit.Assume;
import org.junit.Test;

import net.jsign.WindowsReadOnlyFileLock;

import static java.nio.charset.StandardCharsets.*;
import static net.jsign.DigestAlgorithm.*;
import static net.jsign.SignatureAssert.*;
import static org.junit.Assert.*;

public class MSIFileTest {

    @Test
    public void testIsMSIFile() throws Exception {
        assertFalse(MSIFile.isMSIFile(new File("pom.xml")));
        assertTrue(MSIFile.isMSIFile(new File("target/test-classes/minimal.msi")));

        // small file
        File file = File.createTempFile("small", ".msi");
        FileUtils.writeByteArrayToFile(file, new byte[3]);
        assertFalse(MSIFile.isMSIFile(file));
    }

    @Test
    public void testIsMSIFileWithLockedFile() throws Exception {
        Assume.assumeTrue(System.getProperty("os.name").contains("Windows"));

        File srcFile = new File("target/test-classes/minimal.msi");
        File destFile = new File("target/test-classes/minimal-locked.msi");
        FileUtils.copyFile(srcFile, destFile);

        try (WindowsReadOnlyFileLock lock =  new WindowsReadOnlyFileLock(destFile)) {
            lock.lock();
            assertTrue(MSIFile.isMSIFile(destFile));
        }
    }

    @Test
    public void testCloseTwice() throws Exception {
        MSIFile file = new MSIFile(new File("target/test-classes/minimal.msi"));
        file.close();
        file.close();
    }

    @Test
    public void testComputeDigestWithStreamBeforeExtendedSignature() throws Exception {
        File sourceFile = new File("target/test-classes/minimal.msi");
        File targetFile = new File("target/test-classes/minimal-with-stream-before-extended-signature.msi");

        FileUtils.copyFile(sourceFile, targetFile);

        try (POIFSFileSystem fs = new POIFSFileSystem(targetFile, false)) {
            // stream with a name starting with the bytes 04 42, sorted before the MsiDigitalSignatureEx stream (05 00)
            fs.getRoot().createDocument("\u4204\u3B3F\u4840", new ByteArrayInputStream("Stream sorting before MsiDigitalSignatureEx".getBytes(UTF_8)));
            fs.getRoot().createDocument("\u0005MsiDigitalSignatureEx", new ByteArrayInputStream(new byte[32]));
            fs.writeFilesystem();
        }

        try (MSIFile file = new MSIFile(targetFile)) {
            assertEquals("digest", "e9adb71206c30b1c8875dce692c7ec44c4db419358cb696f0c6714adb57eaff8", Hex.toHexString(file.computeDigest(SHA256)));
        }
    }

    @Test
    public void testComputeDigestWithSignatureStreamInSubStorage() throws Exception {
        File sourceFile = new File("target/test-classes/minimal.msi");
        File targetFile = new File("target/test-classes/minimal-with-signature-stream-in-sub-storage.msi");

        FileUtils.copyFile(sourceFile, targetFile);

        try (POIFSFileSystem fs = new POIFSFileSystem(targetFile, false)) {
            DirectoryEntry storage = fs.getRoot().createDirectory("Storage");
            storage.createDocument("Stream", new ByteArrayInputStream("Ordinary stream in a sub storage".getBytes(UTF_8)));
            // only the DigitalSignature stream of the root storage is excluded from the digest
            storage.createDocument("\u0005DigitalSignature", new ByteArrayInputStream("Stream named DigitalSignature in a sub storage".getBytes(UTF_8)));
            fs.writeFilesystem();
        }

        try (MSIFile file = new MSIFile(targetFile)) {
            assertEquals("digest", "f47731642fc38b0cfda3b4c12db3bb7b044e9b030d2428ce690e52af0c9102e5", Hex.toHexString(file.computeDigest(SHA256)));
        }
    }

    @Test
    public void testRemoveSignature() throws Exception {
        File sourceFile = new File("target/test-classes/minimal-signed-with-signtool.msi");
        File targetFile = new File("target/test-classes/minimal-unsigned.msi");

        FileUtils.copyFile(sourceFile, targetFile);

        try (MSIFile file = new MSIFile(targetFile)) {
            assertSigned(file, SHA1);
            file.setSignature(null);
            file.save();
            assertNotSigned(file);
        }
    }
}
