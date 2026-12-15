/*
 * Copyright 2026 Emmanuel Bourg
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

import java.io.File;
import java.io.IOException;
import java.io.InputStream;

import org.apache.poi.poifs.filesystem.POIFSFileSystem;

/**
 * POI file system computing the size of the file without the free blocks at the end.
 *
 * @since 7.7
 */
class TrimmablePOIFSFileSystem extends POIFSFileSystem {

    TrimmablePOIFSFileSystem(InputStream in) throws IOException {
        super(in);
    }

    TrimmablePOIFSFileSystem(File file, boolean readOnly) throws IOException {
        super(file, readOnly);
    }

    /**
     * Returns the size of the file up to the last used block.
     */
    long getTrimmedSize() {
        int entriesPerBlock = getBigBlockSizeDetails().getBATEntriesPerBlock();
        for (int i = getHeaderBlock().getBATCount() - 1; i >= 0; i--) {
            int occupied = getBATBlockAndIndex(i * entriesPerBlock).getBlock().getOccupiedSize();
            if (occupied > 0) {
                // the header occupies the first block
                return (long) (i * entriesPerBlock + occupied + 1) * getBigBlockSize();
            }
        }
        return getBigBlockSize();
    }
}
