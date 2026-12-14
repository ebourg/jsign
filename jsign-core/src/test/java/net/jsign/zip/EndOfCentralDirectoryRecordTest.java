/*
 * Copyright 2023 Emmanuel Bourg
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

package net.jsign.zip;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.nio.channels.Channels;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import org.junit.Test;

import static org.junit.Assert.*;

public class EndOfCentralDirectoryRecordTest {

    @Test
    public void testLocate() throws Exception {
        File file = new File("target/test-classes/minimal.zip");

        try (SeekableByteChannel channel = Files.newByteChannel(file.toPath(), StandardOpenOption.READ)) {
            EndOfCentralDirectoryRecord record = new EndOfCentralDirectoryRecord();
            assertTrue("record not found", record.locate(channel));
            assertEquals("position", 0x2735, channel.position());
        }
    }

    @Test
    public void testLocateNotFound() throws Exception {
        File file = new File("target/test-classes/minimal.msi");

        try (SeekableByteChannel channel = Files.newByteChannel(file.toPath(), StandardOpenOption.READ)) {
            EndOfCentralDirectoryRecord record = new EndOfCentralDirectoryRecord();
            assertFalse("record found", record.locate(channel));
        }
    }

    @Test
    public void testLoad() throws Exception {
        File file = new File("target/test-classes/minimal.zip");
        try (SeekableByteChannel channel = Files.newByteChannel(file.toPath(), StandardOpenOption.READ)) {
            EndOfCentralDirectoryRecord record = new EndOfCentralDirectoryRecord();
            record.load(channel);

            assertEquals("number of this disks", 0xFFFF, record.numberOfThisDisk);
            assertEquals("number of the disk with the start of the central directory", 0xFFFF, record.numberOfTheDiskWithTheStartOfTheCentralDirectory);
            assertEquals("number of entries", 0xFFFF, record.numberOfEntries);
            assertEquals("number of entries on this disk", 0xFFFF, record.numberOfEntriesOnThisDisk);
            assertEquals("central directory size", -1, record.centralDirectorySize);
            assertEquals("central directory offset", 0xFFFFFFFFL, record.centralDirectoryOffset);
            assertArrayEquals("comment", new byte[0], record.comment);
        }
    }

    @Test
    public void testLoadWithLongComment() throws Exception {
        char[] comment = new char[40000];
        Arrays.fill(comment, 'x');

        File file = new File("target/test-classes/long-comment.zip");
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(file.toPath()))) {
            out.putNextEntry(new ZipEntry("entry"));
            out.setComment(new String(comment));
        }

        try (SeekableByteChannel channel = Files.newByteChannel(file.toPath(), StandardOpenOption.READ)) {
            EndOfCentralDirectoryRecord record = new EndOfCentralDirectoryRecord();
            record.load(channel);

            assertEquals("number of entries", 1, record.numberOfEntries);
            assertEquals("comment length", 40000, record.comment.length);
        }
    }

    @Test
    public void testReadCentralDirectoryOffsetAbove2GB() throws Exception {
        EndOfCentralDirectoryRecord record = new EndOfCentralDirectoryRecord();
        record.numberOfEntries = 1;
        record.numberOfEntriesOnThisDisk = 1;
        record.centralDirectoryOffset = 0x90000000L;

        byte[] data = record.toBuffer().array();

        record = new EndOfCentralDirectoryRecord();
        record.read(Channels.newChannel(new ByteArrayInputStream(data)));

        assertEquals("central directory offset", 0x90000000L, record.centralDirectoryOffset);
    }

    @Test
    public void testLoadInvalid() throws Exception {
        File file = new File("target/test-classes/minimal.msi");
        try (SeekableByteChannel channel = Files.newByteChannel(file.toPath(), StandardOpenOption.READ)) {
            Exception e = assertThrows(IOException.class, () -> new EndOfCentralDirectoryRecord().load(channel));
            assertEquals("message", "End of Central Directory Record not found", e.getMessage());
        }
    }

    @Test
    public void testReadWrongRecord() throws Exception {
        File file = new File("target/test-classes/minimal.zip");
        try (SeekableByteChannel channel = Files.newByteChannel(file.toPath(), StandardOpenOption.READ)) {
            Exception e = assertThrows(IOException.class, () -> new EndOfCentralDirectoryRecord().read(channel));
            assertEquals("message", "Invalid End of Central Directory Record signature 0x4034b50", e.getMessage());
        }
    }
}
