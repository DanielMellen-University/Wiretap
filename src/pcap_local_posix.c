#define _POSIX_C_SOURCE 200809L
#include "pcap_local.h"
#include "pcap_path.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct {
    PcapPath path;
    int parent;
    int directory;
    char stage[64];
    bool created_file;
} PosixStage;

static int open_parent(const PcapPath *path)
{
    int parent = open(path->absolute ? "/" : ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    for (size_t i = 0; parent >= 0 && i + 1 < path->count; ++i) {
        int child = openat(parent, path->names + path->offsets[i],
            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        (void)close(parent);
        parent = child;
    }
    return parent;
}

static const char *last_name(const PcapPath *path)
{
    return path->names + path->offsets[path->count - 1];
}

const char *pcap_local_read(const char *name, FILE **file)
{
    PcapPath path;
    struct stat selected, opened;
    int parent, fd;
    *file = NULL;
    if (!pcap_path_parse(&path, name, false)) {
        return "Choose an explicit local PCAP path without parent traversal.";
    }
    parent = open_parent(&path);
    if (parent < 0) {
        return "Cannot open the saved PCAP parent directory without following links.";
    }
    if (fstatat(parent, last_name(&path), &selected, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISREG(selected.st_mode)) {
        (void)close(parent);
        return "Choose an existing regular saved PCAP file (not a link).";
    }
    fd = openat(parent, last_name(&path), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    (void)close(parent);
    if (fd < 0 || fstat(fd, &opened) != 0 || !S_ISREG(opened.st_mode) ||
        opened.st_dev != selected.st_dev || opened.st_ino != selected.st_ino) {
        if (fd >= 0) {
            (void)close(fd);
        }
        return "Cannot open the selected regular saved PCAP file.";
    }
    *file = fdopen(fd, "rb");
    if (*file == NULL) {
        (void)close(fd);
        return "Cannot read the selected regular saved PCAP file.";
    }
    return NULL;
}

bool pcap_source_info(FILE *file, PcapSourceInfo *info)
{
    struct stat stat;
    if (fstat(fileno(file), &stat) != 0 || !S_ISREG(stat.st_mode) || stat.st_size < 0) {
        return false;
    }
    info->length = (uint64_t)stat.st_size;
#if defined(__APPLE__)
    info->stamps[0] = (uint64_t)stat.st_mtimespec.tv_sec;
    info->stamps[1] = (uint64_t)stat.st_mtimespec.tv_nsec;
    info->stamps[2] = (uint64_t)stat.st_ctimespec.tv_sec;
    info->stamps[3] = (uint64_t)stat.st_ctimespec.tv_nsec;
#else
    info->stamps[0] = (uint64_t)stat.st_mtim.tv_sec;
    info->stamps[1] = (uint64_t)stat.st_mtim.tv_nsec;
    info->stamps[2] = (uint64_t)stat.st_ctim.tv_sec;
    info->stamps[3] = (uint64_t)stat.st_ctim.tv_nsec;
#endif
    return true;
}

void pcap_stage_abort(PcapStage *output)
{
    PosixStage *stage = output->state;
    if (output->file != NULL) {
        (void)fclose(output->file);
    }
    if (stage != NULL) {
        if (stage->directory >= 0) {
            struct stat opened, named;
            if (stage->created_file) {
                (void)unlinkat(stage->directory, "capture", 0);
            }
            if (fstat(stage->directory, &opened) == 0 &&
                fstatat(stage->parent, stage->stage, &named, AT_SYMLINK_NOFOLLOW) == 0 &&
                opened.st_dev == named.st_dev && opened.st_ino == named.st_ino &&
                opened.st_uid == geteuid()) {
                (void)unlinkat(stage->parent, stage->stage, AT_REMOVEDIR);
            }
            (void)close(stage->directory);
        }
        if (stage->parent >= 0) {
            (void)close(stage->parent);
        }
        free(stage);
    }
    *output = (PcapStage){0};
}

static const char *stage_error(PcapStage *output, const char *error)
{
    pcap_stage_abort(output);
    return error;
}

static int make_stage_directory(int parent, const char *name)
{
    /* The offline save command is single-threaded. A restrictive caller umask
       must not strand a mode-000 directory that we cannot open for cleanup. */
    mode_t previous = umask(S_IRWXG | S_IRWXO);
    int result = mkdirat(parent, name, S_IRWXU);
    int cause = errno;
    (void)umask(previous);
    errno = cause;
    return result;
}

static int make_stage_file(int directory)
{
    mode_t previous = umask(S_IRWXG | S_IRWXO);
    int fd = openat(directory, "capture", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
        S_IRUSR | S_IWUSR);
    int cause = errno;
    (void)umask(previous);
    errno = cause;
    return fd;
}

const char *pcap_stage_open(PcapStage *output, const char *name)
{
    PosixStage *stage = calloc(1, sizeof *stage);
    struct stat info;
    int fd;
    *output = (PcapStage){0};
    if (stage == NULL) {
        return "Not enough memory to stage the PCAP.";
    }
    output->state = stage;
    stage->directory = stage->parent = -1;
    if (!pcap_path_parse(&stage->path, name, false) || !pcap_path_export_name(&stage->path)) {
        return stage_error(output, "Choose a new local destination ending in .pcap, without parent traversal.");
    }
    stage->parent = open_parent(&stage->path);
    if (stage->parent < 0) {
        return stage_error(output, "Cannot open the destination directory without following links.");
    }
    if (fstat(stage->parent, &info) != 0 || info.st_uid != geteuid() ||
        (info.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        return stage_error(output, "Choose a destination directory you own that other accounts cannot write.");
    }
    if (fstatat(stage->parent, last_name(&stage->path), &info, AT_SYMLINK_NOFOLLOW) == 0) {
        return stage_error(output, "PCAP destination already exists; nothing was overwritten.");
    }
    if (errno != ENOENT) {
        return stage_error(output, "Cannot check the PCAP destination.");
    }
    for (unsigned i = 0; i < 32; ++i) {
        char candidate[sizeof stage->stage];
        int n = snprintf(candidate, sizeof candidate, ".wiretap-%ld-%u", (long)getpid(), i);
        if (n < 0 || (size_t)n >= sizeof candidate) {
            break;
        }
        if (make_stage_directory(stage->parent, candidate) == 0) {
            for (int j = 0; j <= n; ++j) {
                stage->stage[j] = candidate[j];
            }
            break;
        }
        if (errno != EEXIST) {
            break;
        }
    }
    if (stage->stage[0] == '\0') {
        return stage_error(output, "Cannot create private staging beside the PCAP destination.");
    }
    stage->directory = openat(stage->parent, stage->stage,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (stage->directory < 0 || fstat(stage->directory, &info) != 0 ||
        info.st_uid != geteuid() || (info.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
        return stage_error(output, "Cannot verify the private PCAP staging directory.");
    }
    fd = make_stage_file(stage->directory);
    if (fd < 0) {
        return stage_error(output, "Cannot create the staged PCAP file.");
    }
    stage->created_file = true;
    output->file = fdopen(fd, "wb");
    if (output->file == NULL) {
        (void)close(fd);
        return stage_error(output, "Cannot write the staged PCAP file.");
    }
    return NULL;
}

const char *pcap_stage_commit(PcapStage *output)
{
    PosixStage *stage = output->state;
    if (fflush(output->file) != 0 || fsync(fileno(output->file)) != 0) {
        return stage_error(output, "Cannot flush the staged PCAP; nothing was exported.");
    }
    if (fclose(output->file) != 0) {
        output->file = NULL;
        return stage_error(output, "Cannot close the staged PCAP; nothing was exported.");
    }
    output->file = NULL;
    if (linkat(stage->directory, "capture", stage->parent, last_name(&stage->path), 0) != 0) {
        return stage_error(output, errno == EEXIST ?
            "PCAP destination already exists; nothing was overwritten." :
            "Cannot publish the staged PCAP without overwriting; nothing was exported.");
    }
    pcap_stage_abort(output);
    return NULL;
}
