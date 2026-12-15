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

/**
 * POI file system modifying the file in place without mapping it in memory.
 * The free blocks at the end of the file are removed when the file is written.
 *
 * @since 7.6
 */
class UnmappedPOIFSFileSystem extends TrimmablePOIFSFileSystem {

    private final UnmappedFileDataSource dataSource;

    UnmappedPOIFSFileSystem(File file) throws IOException {
        super(file, true);

        _data.close();
        dataSource = new UnmappedFileDataSource(file);
        _data = dataSource;
    }

    @Override
    public void writeFilesystem() throws IOException {
        super.writeFilesystem();

        dataSource.flush();
        dataSource.getChannel().truncate(getTrimmedSize());
    }
}
