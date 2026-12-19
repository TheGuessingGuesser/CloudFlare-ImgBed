// WebDAV 服务支持
import { fetchOthersConfig } from "../utils/sysConfig";
import { getDatabase } from "../utils/databaseAdapter";
import { createApiToken } from "../api/manage/apiTokens";
import { sanitizeUploadFolder, sanitizeFileName } from "../upload/uploadTools";
import { moveFileInIndex, addFileToIndex, batchMoveFilesInIndex } from "../utils/indexManager.js";
import { purgeCFCache } from "../utils/purgeCache";

export async function onRequest(context) {
    const { request, env } = context;

    const authResponse = await checkAuth(request, env);
    if (authResponse) return authResponse;

    // 从请求路径中替换第一个 /dav 部分
    const url = new URL(request.url);
    url.pathname = url.pathname.replace(/^\/dav/, '') || '/';
    const modifiedRequest = new Request(url.toString(), request);

    switch (modifiedRequest.method) {
        case 'OPTIONS': return handleOptions(modifiedRequest);
        case 'PROPFIND': return handlePropfind(modifiedRequest, env);
        case 'PUT': return handlePut(modifiedRequest, env);
        case 'DELETE': return handleDelete(modifiedRequest, env);
        case 'GET': return handleGet(modifiedRequest, env);
        case 'HEAD': return handleHead(modifiedRequest, env);
        case 'COPY': return handleCopy(modifiedRequest, env, context);
        case 'MOVE': return handleMove(modifiedRequest, env, context);
        case 'PROPPATCH': return handleProppatch(modifiedRequest);
        case 'LOCK': return handleLock(modifiedRequest);
        case 'UNLOCK': return handleUnlock();
        case 'MKCOL': return new Response(null, { status: 201 });
        default: return new Response('Method Not Allowed', { status: 405 });
    }
}

// --- UTILITY FUNCTIONS ---

async function getApiHeaders(env) {
    const othersConfig = await fetchOthersConfig(env);
    let token = othersConfig.webDAV.internalToken;

    // token 不存在时自动创建并更新 WebDAV 设置
    if (!token) {
        const db = getDatabase(env);
        const tokenResult = await createApiToken(
            db,
            'WebDAV Internal Token',
            ['list', 'upload', 'delete'],
            'system',
            null,
            false,
            'internal'
        );
        token = tokenResult.token;

        // 更新 others config 中的 WebDAV 设置
        const settingsStr = await db.get('manage@sysConfig@others');
        const settings = settingsStr ? JSON.parse(settingsStr) : {};
        if (!settings.webDAV) settings.webDAV = {};
        settings.webDAV.internalToken = token;
        settings.webDAV.internalTokenId = tokenResult.id;
        await db.put('manage@sysConfig@others', JSON.stringify(settings));
    }

    return {
        'Authorization': `Bearer ${token}`,
    };
}

async function checkAuth(request, env) {
    const othersConfig = await fetchOthersConfig(env);

    const enabled = othersConfig.webDAV.enabled;
    if (!enabled) return new Response('WebDAV is disabled', { status: 403 }); // WebDAV disabled

    const davUser = othersConfig.webDAV.username;
    const davPass = othersConfig.webDAV.password;
    if (!davUser || !davPass) return null; // No auth required

    const authHeader = request.headers.get('Authorization');
    if (!authHeader) {
        return new Response('Authorization required', {
            status: 401,
            headers: { 'WWW-Authenticate': 'Basic realm="WebDAV"' },
        });
    }

    const [scheme, encoded] = authHeader.split(' ');
    if (scheme !== 'Basic' || !encoded) {
        return new Response('Malformed Authorization header', { status: 400 });
    }

    const [user, pass] = atob(encoded).split(':');
    if (user !== davUser || pass !== davPass) {
        return new Response('Invalid credentials', { status: 403 });
    }

    return null;
}

// 展示用文件名：去除上传时自动添加的时间戳前缀（13位毫秒时间戳 + 下划线）
function displayName(name) {
    return name.split('/').pop().replace(/^\d{13}_/, '');
}

// --- WEBDAV METHOD HANDLERS ---

function handleOptions(request) {
    return new Response(null, {
        status: 204,
        headers: {
            'Allow': 'OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, MKCOL, COPY, MOVE, LOCK, UNLOCK',
            'DAV': '1, 2',
            'MS-Author-Via': 'DAV',
        },
    });
}

async function handleGet(request, env) {
    const path = decodeURIComponent(new URL(request.url).pathname);

    if (path.endsWith('/')) { // Directory listing
        try {
            const dir = path === '/' ? '' : path.substring(1, path.length - 1);
            const contents = await fetchDirectoryContents(dir, env, request);
            const html = generateDirectoryListingHtml(path, contents);
            return new Response(html, { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
        } catch (error) {
            console.error('GET (directory) failed:', error.stack);
            return new Response(`Error listing directory: ${error.message}`, { status: 500 });
        }
    } else { // File download
        try {
            const fileUrl = new URL(`/file${path}`, request.url);

            const fileResponse = await fetch(fileUrl.toString());

            if (!fileResponse.ok) {
                 return new Response('File not found', { status: fileResponse.status, statusText: fileResponse.statusText });
            }

            const response = new Response(fileResponse.body, fileResponse);
            response.headers.set('Access-Control-Allow-Origin', '*');

            return response;
        } catch (error) {
            console.error('GET (file) failed:', error.stack);
            return new Response(`Error getting file: ${error.message}`, { status: 500 });
        }
    }
}

async function handlePut(request, env) {
    const fullPath = decodeURIComponent(new URL(request.url).pathname.substring(1));
    if (!fullPath || fullPath.endsWith('/')) {
        return new Response('Invalid file name', { status: 400 });
    }

    const lastSlashIndex = fullPath.lastIndexOf('/');
    let uploadFolder = lastSlashIndex > -1 ? fullPath.substring(0, lastSlashIndex) : '';
    const fileName = lastSlashIndex > -1 ? fullPath.substring(lastSlashIndex + 1) : fullPath;

    // 路径安全处理：防止路径穿越
    if (uploadFolder) {
        // 防止双重编码绕过：仅在检测到编码字符时解码
        if (/%[0-9a-fA-F]{2}/.test(uploadFolder)) {
            try { uploadFolder = decodeURIComponent(uploadFolder); } catch (e) { /* ignore */ }
        }
        uploadFolder = sanitizeUploadFolder(uploadFolder);
    }

    // 目标文件ID（uploadNameType=origin 时的命名规则）
    const targetId = uploadFolder
        ? `${uploadFolder}/${sanitizeFileName(fileName)}`
        : sanitizeFileName(fileName);

    // Overwrite 请求头：T（默认）允许覆盖已存在的文件，F 则返回 412
    const overwrite = (request.headers.get('Overwrite') || 'T').toUpperCase() !== 'F';

    // 检查目标文件是否已存在
    let existingReplaced = false;
    try {
        const dirContents = await fetchDirectoryContents(uploadFolder, env, request);
        const existing = dirContents.files.find(f => f.name === targetId);
        if (existing) {
            if (!overwrite) {
                return new Response('Precondition Failed', { status: 412 });
            }

            // 覆盖前先删除旧文件（删除失败则中止，避免产生重复文件）
            const deleteUrl = new URL(`/api/manage/delete/${encodeURI(existing.name)}`, request.url);
            const deleteResponse = await fetch(deleteUrl.toString(), {
                method: 'DELETE',
                headers: await getApiHeaders(env)
            });
            const deleteResult = await deleteResponse.json().catch(() => ({ success: false }));
            if (!deleteResult.success) {
                console.error('PUT overwrite: failed to delete existing file:', JSON.stringify(deleteResult));
                return new Response(`Overwrite failed: ${deleteResult.error || 'delete error'}`, { status: 500 });
            }
            existingReplaced = true;
        }
    } catch (error) {
        console.error('PUT existence check failed:', error.message);
        return new Response(`Failed to check existing file: ${error.message}`, { status: 500 });
    }

    const fileContent = await request.blob();
    const formData = new FormData();
    formData.append('file', fileContent, fileName);

    const uploadUrl = new URL(`/upload`, request.url);
    if (uploadFolder) {
        uploadUrl.searchParams.set('uploadFolder', uploadFolder);
    }
    // 使用原始文件名（不添加时间戳前缀）
    uploadUrl.searchParams.set('uploadNameType', 'origin');

    // 获取 WebDAV 配置的上传渠道
    const othersConfig = await fetchOthersConfig(env);
    const webdavConfig = othersConfig.webDAV || {};
    if (webdavConfig.uploadChannel) {
        uploadUrl.searchParams.set('uploadChannel', webdavConfig.uploadChannel);
    }
    if (webdavConfig.channelName) {
        uploadUrl.searchParams.set('channelName', webdavConfig.channelName);
    }

    try {
        const response = await fetch(uploadUrl.toString(), { 
            method: 'POST', 
            body: formData,
            headers: await getApiHeaders(env)
        });
        const result = await response.json(); 
        if (response.ok && Array.isArray(result) && result.length > 0 && result[0].src) {
            // 覆盖已有文件返回 204 No Content，新建返回 201 Created
            return new Response(null, { status: existingReplaced ? 204 : 201 });
        } else {
            const errorMsg = result.error || JSON.stringify(result);
            console.error('Upload API error:', errorMsg);
            return new Response(`Upload failed: ${errorMsg}`, { status: 500 });
        }
    } catch (error) {
        console.error('Fetch to upload API failed:', error.stack);
        return new Response('Failed to contact upload service', { status: 502 });
    }
}

async function handleDelete(request, env) {
    const path = decodeURIComponent(new URL(request.url).pathname.substring(1));
    if (!path) return new Response('Invalid path for DELETE', { status: 400 });

    const isFolder = path.endsWith('/');
    const cleanPath = isFolder ? path.slice(0, -1) : path;
    
    const deleteUrl = new URL(`/api/manage/delete/${cleanPath}`, request.url);
    if (isFolder) deleteUrl.searchParams.set('folder', 'true');

    try {
        const response = await fetch(deleteUrl.toString(), {
            method: 'DELETE',
            headers: await getApiHeaders(env)
        });
        const result = await response.json();
        if (result.success) {
            return new Response(null, { status: 204 }); // No Content
        } else {
            console.error('Delete API error:', JSON.stringify(result));
            return new Response(`Deletion failed: ${result.error || 'API error'}`, { status: 500 });
        }
    } catch (error) {
        console.error('Delete operation failed:', error.stack);
        return new Response(`Internal server error: ${error.message}`, { status: 500 });
    }
}

async function handlePropfind(request, env) {
    const path = decodeURIComponent(new URL(request.url).pathname);
    try {
        const dir = path === '/' ? '' : path.substring(1, path.endsWith('/') ? path.length - 1 : path.length);
        const contents = await fetchDirectoryContents(dir, env, request);
        const xml = generateWebDAVXml(path, contents);
        return new Response(xml, { status: 207, headers: { 'Content-Type': 'application/xml; charset=utf-8' } });
    } catch (error) {
        console.error('Propfind failed:', error.stack);
        return new Response(`Failed to list files: ${error.message}`, { status: 500 });
    }
}

// --- API DATA FETCHING ---

async function fetchDirectoryContents(dir, env, request) {
    let allFiles = [];
    let allDirectories = [];
    const count = -1; // Fetch all items

    const listUrl = new URL(`/api/manage/list`, request.url);
    listUrl.searchParams.set('dir', dir);
    listUrl.searchParams.set('count', count);

    const response = await fetch(listUrl.toString(), { headers: await getApiHeaders(env) });
    if (!response.ok) {
        const errorText = await response.text();
        throw new Error(`API fetch error: Status ${response.status} - ${errorText}`);
    }
    
    const result = await response.json();
    if (result.error) {
        throw new Error(`API error: ${result.error} - ${result.message}`);
    }

    if (result.files && result.files.length > 0) allFiles = allFiles.concat(result.files);
    if (result.directories && result.directories.length > 0) allDirectories = allDirectories.concat(result.directories);


    return { files: allFiles, directories: [...new Set(allDirectories)] };
}

// --- HTML and XML GENERATION ---

function generateDirectoryListingHtml(basePath, contents) {
    let fileLinks = '';
    let dirLinks = '';

    for (const dir of contents.directories) {
        const fullDirPath = `/dav/${dir}/`;
        const dirName = dir.split('/').pop();
        dirLinks += `<li><a href="${fullDirPath}"><strong>${dirName}/</strong></a></li>`;
    }

    for (const file of contents.files) {
        const fullFilePath = `/dav/${file.name}`; 
        const fileName = displayName(file.name);
        const fileSize = file.metadata && file.metadata['FileSize'] 
            ? `${file.metadata['FileSize']} MB` 
            : 'N/A';
        fileLinks += `<li><a href="${fullFilePath}">${fileName}</a> - ${fileSize}</li>`;
    }
    
    let parentDirLink = '';
    if (basePath !== '/') {
        const parentPath = new URL('..', `http://dummy.com${basePath}`).pathname;
        parentDirLink = `<li><a href="/dav${parentPath}"><strong>../ (Parent Directory)</strong></a></li>`;
    }

    return `<!DOCTYPE html><html><head><title>Index of ${basePath}</title><meta name="viewport" content="width=device-width, initial-scale=1.0"><style>body{font-family:sans-serif;padding:20px}li{margin:5px 0}</style></head><body><h1>Index of ${basePath}</h1><ul>${parentDirLink}${dirLinks}${fileLinks}</ul></body></html>`;
}

function generateWebDAVXml(basePath, contents) {
    let responses = '';
    const currentPath = basePath.endsWith('/') ? basePath : `${basePath}/`;

    responses += createCollectionXml(currentPath);

    for (const dir of contents.directories) {
        responses += createCollectionXml(`/${dir}/`);
    }
    for (const file of contents.files) {
        responses += createFileXml(file);
    }
    return `<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">${responses}</D:multistatus>`;
}

function createCollectionXml(path) {
    const now = new Date().toUTCString();
    const cleanPath = path.endsWith('/') ? path.slice(0, -1) : path;
    const name = cleanPath.split('/').pop() || '';
    return `<D:response><D:href>${encodeURI(path)}</D:href><D:propstat><D:prop><D:displayname>${name}</D:displayname><D:resourcetype><D:collection/></D:resourcetype><D:creationdate>${now}</D:creationdate><D:getlastmodified>${now}</D:getlastmodified></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>`;
}

function createFileXml(file) {
    // 文件大小：优先 FileSizeBytes（字节），回退到 FileSize（MB）转字节
    let fileSize = "0";
    if (file.metadata) {
        if (file.metadata['FileSizeBytes']) {
            fileSize = String(file.metadata['FileSizeBytes']);
        } else if (file.metadata['FileSize']) {
            fileSize = String(Math.round(parseFloat(file.metadata['FileSize']) * 1024 * 1024));
        }
    }
    // 修改时间：使用上传时间戳，回退到当前时间
    const timestamp = file.metadata && file.metadata['TimeStamp']
        ? new Date(Number(file.metadata['TimeStamp'])).toUTCString()
        : new Date().toUTCString();
    const contentType = file.metadata && file.metadata['FileType'] ? file.metadata['FileType'] : "application/octet-stream";
    return `<D:response><D:href>${encodeURI(`/dav/${file.name}`)}</D:href><D:propstat><D:prop><D:displayname>${displayName(file.name)}</D:displayname><D:resourcetype/><D:creationdate>${timestamp}</D:creationdate><D:getlastmodified>${timestamp}</D:getlastmodified><D:getcontentlength>${fileSize}</D:getcontentlength><D:getcontenttype>${contentType}</D:getcontenttype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>`;
}

// --- NATIVE WEBDAV MOVE / COPY (KV + index, no internal HTTP fetch, no manage token) ---

// 从 Destination 请求头解析目标 ID；路径不在 /dav 下则返回 null（不再强制校验 host，兼容自定义域名 / 反向代理 / 端口）
function destinationIdFromRequest(request) {
    const destHeader = request.headers.get('Destination');
    if (!destHeader) return null;
    let destUrl;
    try {
        destUrl = new URL(destHeader, request.url);
    } catch (e) {
        return null;
    }
    let rawPath;
    try {
        rawPath = decodeURIComponent(destUrl.pathname);
    } catch (e) {
        return null;
    }
    if (!/^\/dav(?=\/|$)/.test(rawPath)) return null;
    const path = rawPath.replace(/^\/dav(?=\/|$)/, '');
    return path.replace(/^\/+/, '').replace(/\/+$/, '');
}

function resourceIdFromUrl(urlString) {
    return decodeURIComponent(new URL(urlString).pathname).replace(/^\/+/, '').replace(/\/+$/, '');
}

function folderPrefixOf(id) {
    const i = id.lastIndexOf('/');
    return i === -1 ? '' : id.slice(0, i + 1);
}

// 将资源 ID 转为可安全用于 URL 的路径（逐段编码，保留 /）
function encodeIdForPath(id) {
    return id.split('/').map(encodeURIComponent).join('/');
}

// 读取源记录；找不到返回 null
async function readSource(db, srcId) {
    const src = await db.getWithMetadata(srcId);
    if (!src || src.value === null || src.value === undefined) return null;
    return { value: src.value, metadata: src.metadata || {} };
    return src;
}

// 列出某前缀下的全部 key（分页直到完成）
async function listKeysUnderPrefix(db, prefix) {
    const keys = [];
    let cursor;
    do {
        const page = await db.list(cursor ? { prefix, cursor } : { prefix });
        for (const k of page.keys || []) keys.push(k.name);
        cursor = page.list_complete ? undefined : page.cursor;
    } while (cursor);
    return keys;
}

// 判断 id 是否为目录（其下存在子记录）
async function isDirectory(db, id) {
    const keys = await listKeysUnderPrefix(db, id + '/');
    return keys.length > 0;
}

// 清除某个文件的旧 CDN 地址缓存（失败不影响结果）
async function purgeOldFileCache(request, env, id) {
    try {
        const oldCdn = new URL(request.url);
        oldCdn.pathname = `/file/${encodeIdForPath(id)}`;
        await purgeCFCache(env, oldCdn.toString());
    } catch (e) {
        console.error('MOVE cache purge failed:', e.message);
    }
}

async function handleMove(request, env, context) {
    const srcId = resourceIdFromUrl(request.url);
    const destId = destinationIdFromRequest(request);
    if (!srcId || !destId) return new Response('Destination header is required', { status: 400 });
    if (destId === srcId) return new Response('Source and destination are the same', { status: 403 });
    if (destId.startsWith(srcId + '/')) return new Response('Cannot move a resource into itself', { status: 403 });

    const overwrite = (request.headers.get('Overwrite') || 'T').toUpperCase() !== 'F';
    const db = getDatabase(env);

    const src = await readSource(db, srcId);
    if (!src) {
        // 源不是文件记录：检查是否为目录（存在子记录）
        if (await isDirectory(db, srcId)) {
            return moveDirectory(request, env, context, db, srcId, destId, overwrite);
        }
        return new Response('Source not found', { status: 404 });
    }

    const existing = await db.getWithMetadata(destId);
    const destExists = !!(existing && existing.value !== null);
    if (destExists && !overwrite) return new Response('Precondition Failed', { status: 412 });

    const newMetadata = { ...src.metadata, Directory: folderPrefixOf(destId) };

    // 1) 先写新 key（value 原样保留：TelegramNew 的分块记录 value 是分块列表，不改动）
    await db.put(destId, src.value, { metadata: newMetadata });
    // 2) 再删旧 key（目标若原本存在，put 已覆盖，无需额外删除）
    await db.delete(srcId);

    // 3) 更新索引
    try {
        const res = await moveFileInIndex(context, srcId, destId, newMetadata);
        if (!res.success) console.error('MOVE index update failed:', res.error);
    } catch (e) {
        console.error('MOVE index update threw:', e.message);
    }

    // 4) 清除旧 CDN 地址缓存
    await purgeOldFileCache(request, env, srcId);

    return new Response(null, { status: destExists ? 204 : 201 });
}

// 目录移动：把 srcId/ 下所有记录递归迁移到 destId/ 下，更新 Directory 元数据、索引并清缓存
async function moveDirectory(request, env, context, db, srcId, destId, overwrite) {
    const srcPrefix = srcId + '/';
    const destPrefix = destId + '/';

    const childKeys = (await listKeysUnderPrefix(db, srcPrefix)).sort();

    // 收集有效子记录
    const items = [];
    for (const oldKey of childKeys) {
        const rec = await db.getWithMetadata(oldKey);
        if (!rec || rec.value === null) continue;
        const newKey = destPrefix + oldKey.slice(srcPrefix.length);
        items.push({
            oldKey,
            newKey,
            value: rec.value,
            metadata: { ...(rec.metadata || {}), Directory: folderPrefixOf(newKey) },
        });
    }
    if (items.length === 0) return new Response('Source not found', { status: 404 });

    // 目标目录已有内容时：仅在 Overwrite: T 下允许
    const destHasChildren = await isDirectory(db, destId);
    if (destHasChildren && !overwrite) return new Response('Precondition Failed', { status: 412 });

    // 1) 逐条：先写新 key，再删旧 key
    for (const it of items) {
        await db.put(it.newKey, it.value, { metadata: it.metadata });
        await db.delete(it.oldKey);
    }

    // 2) 批量更新索引（一次 move 操作记录）
    try {
        const res = await batchMoveFilesInIndex(context, items.map(it => ({
            originalFileId: it.oldKey,
            newFileId: it.newKey,
            metadata: it.metadata,
        })));
        if (!res.success) console.error('MOVE dir index update failed:', res.error);
    } catch (e) {
        console.error('MOVE dir index update threw:', e.message);
    }

    // 3) 清除所有旧 CDN 地址缓存
    for (const it of items) {
        await purgeOldFileCache(request, env, it.oldKey);
    }

    return new Response(null, { status: destHasChildren ? 204 : 201 });
}

async function handleCopy(request, env, context) {
    const srcId = resourceIdFromUrl(request.url);
    const destId = destinationIdFromRequest(request);
    if (!srcId || !destId) return new Response('Destination header is required', { status: 400 });
    if (destId === srcId) return new Response('Source and destination are the same', { status: 403 });

    const overwrite = (request.headers.get('Overwrite') || 'T').toUpperCase() !== 'F';
    const db = getDatabase(env);

    const src = await readSource(db, srcId);
    if (!src) return new Response('Source not found', { status: 404 });

    const existing = await db.getWithMetadata(destId);
    const destExists = !!(existing && existing.value !== null);
    if (destExists && !overwrite) return new Response('Precondition Failed', { status: 412 });

    const newMetadata = { ...src.metadata, Directory: folderPrefixOf(destId) };
    await db.put(destId, src.value, { metadata: newMetadata });
    try {
        await addFileToIndex(context, destId, newMetadata);
    } catch (e) {
        console.error('COPY index update threw:', e.message);
    }
    return new Response(null, { status: destExists ? 204 : 201 });
}
async function handleProppatch(request) {
    const body = await request.text().catch(() => '');
    const href = encodeURI(new URL(request.url).pathname);
    const names = [];
    const propRe = /<(?:[A-Za-z0-9_.-]+:)?(?:set|remove)\b[^>]*>[\s\S]*?<(?:[A-Za-z0-9_.-]+:)?prop\b[^>]*>([\s\S]*?)<\/(?:[A-Za-z0-9_.-]+:)?prop>/g;
    let m;
    while ((m = propRe.exec(body)) !== null) {
        const tagRe = /<((?:[A-Za-z0-9_.-]+:)?[A-Za-z0-9_.-]+)(?:\s[^>]*)?\/?>/g;
        let t;
        while ((t = tagRe.exec(m[1])) !== null) names.push(t[1]);
    }
    const props = names.map(n => `<${n}/>`).join('');
    const xml = `<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:"><D:response><D:href>${href}</D:href><D:propstat><D:prop>${props}</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>`;
    return new Response(xml, { status: 207, headers: { 'Content-Type': 'application/xml; charset=utf-8' } });
}

// LOCK：返回兼容的伪锁令牌，不做真正的互斥（服务为单用户模式）
async function handleLock(request) {
    const token = `opaquelocktoken:${crypto.randomUUID()}`;
    const href = encodeURI(new URL(request.url).pathname);
    const xml = `<?xml version="1.0" encoding="utf-8"?><D:prop xmlns:D="DAV:"><D:lockdiscovery><D:activelock><D:locktype><D:write/></D:locktype><D:lockscope><D:exclusive/></D:lockscope><D:depth>0</D:depth><D:owner/><D:timeout>Second-3600</D:timeout><D:locktoken><D:href>${token}</D:href></D:locktoken><D:lockroot><D:href>${href}</D:href></D:lockroot></D:activelock></D:lockdiscovery></D:prop>`;
    return new Response(xml, {
        status: 200,
        headers: { 'Content-Type': 'application/xml; charset=utf-8', 'Lock-Token': `<${token}>` },
    });
}

function handleUnlock() {
    return new Response(null, { status: 204 });
}

async function handleHead(request, env) {
    const response = await handleGet(request, env);
    return new Response(null, { status: response.status, statusText: response.statusText, headers: response.headers });
}

// --- API DATA FETCHING ---
