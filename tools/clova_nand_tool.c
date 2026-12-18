/*
 * clova_nand_tool.c — Strictly O_RDONLY NAND audit, ECC dump, and RAW+OOB dump
 * for LINE Clova ON+ (Amlogic A113X / meson_nand, Linux 6.12.32).
 *
 * ZERO NAND write/erase capability: opens /dev/mtd*ro exclusively with O_RDONLY.
 * Produces byte-exact images compatible with mtd-utils nanddump (--bb=padbad for ECC,
 * -n -o --bb=dumpbad for RAW+OOB).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <mtd/mtd-abi.h>

static void die(const char *msg) {
    fprintf(stderr, "ERROR: %s: %s (errno=%d)\n", msg, strerror(errno), errno);
    exit(1);
}

static int open_ro(const char *dev) {
    int fd = open(dev, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "ERROR: open(%s, O_RDONLY) failed: %s (errno=%d)\n", dev, strerror(errno), errno);
        exit(1);
    }
    return fd;
}

static void write_all(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            die("write(stdout)");
        }
        off += (size_t)n;
    }
}

static int cmd_audit(int scan_mtd1_headers) {
    for (int idx = 0; idx < 4; idx++) {
        char dev[32];
        snprintf(dev, sizeof(dev), "/dev/mtd%dro", idx);
        int fd = open(dev, O_RDONLY);
        if (fd < 0) {
            snprintf(dev, sizeof(dev), "/dev/mtd%d", idx);
            fd = open(dev, O_RDONLY);
            if (fd < 0) {
                fprintf(stderr, "ERROR: cannot open /dev/mtd%dro or /dev/mtd%d: %s\n", idx, idx, strerror(errno));
                return 1;
            }
        }

        struct mtd_info_user info;
        memset(&info, 0, sizeof(info));
        if (ioctl(fd, MEMGETINFO, &info) < 0) {
            fprintf(stderr, "ERROR: MEMGETINFO(%s) failed: %s\n", dev, strerror(errno));
            close(fd);
            return 1;
        }

        struct mtd_ecc_stats st;
        memset(&st, 0, sizeof(st));
        int has_ecc = (ioctl(fd, ECCGETSTATS, &st) == 0);

        uint32_t total_blocks = info.erasesize ? (info.size / info.erasesize) : 0;
        uint32_t bad_count = 0;
        printf("MTD%d dev=%s size=%u erasesize=%u writesize=%u oobsize=%u blocks=%u",
               idx, dev, info.size, info.erasesize, info.writesize, info.oobsize, total_blocks);
        if (has_ecc) {
            printf(" ecc_corrected=%u ecc_failed=%u badblocks=%u bbtblocks=%u",
                   st.corrected, st.failed, st.badblocks, st.bbtblocks);
        }
        printf("\n");

        for (uint32_t b = 0; b < total_blocks; b++) {
            loff_t off = (loff_t)b * (loff_t)info.erasesize;
            int is_bad = ioctl(fd, MEMGETBADBLOCK, &off);
            if (is_bad > 0) {
                bad_count++;
                printf("MTD%d_BADBLOCK block=%u offset=0x%08llx\n", idx, b, (unsigned long long)off);
            } else if (is_bad < 0) {
                fprintf(stderr, "WARN: MEMGETBADBLOCK(%s, block=%u) failed: %s\n", dev, b, strerror(errno));
                break;
            }
        }
        printf("MTD%d_BADBLOCK_TOTAL=%u\n", idx, bad_count);

        /* Strictly O_RDONLY UBI header & ECC check on mtd1 (NO ubiattach -> ZERO NAND writes!) */
        if (idx == 1 && scan_mtd1_headers && info.writesize > 0) {
            uint8_t *pbuf = malloc(info.writesize);
            if (!pbuf) die("malloc");
            uint32_t ubi_ec = 0, ubi_vid = 0, empty_ec = 0, ecc_err_ec = 0;
            struct mtd_ecc_stats st_before, st_after;
            memset(&st_before, 0, sizeof(st_before));
            ioctl(fd, ECCGETSTATS, &st_before);

            for (uint32_t b = 0; b < total_blocks; b++) {
                loff_t off = (loff_t)b * (loff_t)info.erasesize;
                if (ioctl(fd, MEMGETBADBLOCK, &off) > 0) continue;

                struct mtd_ecc_stats sb, sa;
                memset(&sb, 0, sizeof(sb));
                memset(&sa, 0, sizeof(sa));
                ioctl(fd, ECCGETSTATS, &sb);
                ssize_t r0 = pread(fd, pbuf, info.writesize, off);
                ioctl(fd, ECCGETSTATS, &sa);

                if (r0 != (ssize_t)info.writesize || sa.failed > sb.failed) {
                    ecc_err_ec++;
                    printf("MTD1_EC_ECC_ERR block=%u offset=0x%08llx r=%zd errno=%d failed_delta=%u\n",
                           b, (unsigned long long)off, r0, (r0 < 0 ? errno : 0), sa.failed - sb.failed);
                } else if (memcmp(pbuf, "UBI#", 4) == 0) {
                    ubi_ec++;
                    /* Check VID header at page 1 (offset + writesize) */
                    ssize_t r1 = pread(fd, pbuf, info.writesize, off + info.writesize);
                    if (r1 == (ssize_t)info.writesize && memcmp(pbuf, "UBI!", 4) == 0) {
                        ubi_vid++;
                    }
                } else if (pbuf[0] == 0xFF && pbuf[1] == 0xFF && pbuf[2] == 0xFF && pbuf[3] == 0xFF) {
                    empty_ec++;
                }
            }
            memset(&st_after, 0, sizeof(st_after));
            ioctl(fd, ECCGETSTATS, &st_after);
            printf("MTD1_UBI_SCAN good_ec=%u good_vid=%u empty_ec=%u ec_ecc_err=%u ecc_failed_before=%u ecc_failed_after=%u ecc_corrected_delta=%u\n",
                   ubi_ec, ubi_vid, empty_ec, ecc_err_ec,
                   st_before.failed, st_after.failed, st_after.corrected - st_before.corrected);
            free(pbuf);
        }

        close(fd);
    }
    printf("NAND_AUDIT_RO_OK\n");
    return 0;
}

static int cmd_dump_ecc(const char *dev) {
    int fd = open_ro(dev);
    struct mtd_info_user info;
    memset(&info, 0, sizeof(info));
    if (ioctl(fd, MEMGETINFO, &info) < 0) die("MEMGETINFO");
    if (info.writesize == 0 || info.erasesize == 0) die("invalid mtd geometry");

    uint8_t *pbuf = malloc(info.writesize);
    uint8_t *ff_block = malloc(info.erasesize);
    if (!pbuf || !ff_block) die("malloc");
    memset(ff_block, 0xFF, info.erasesize);

    uint32_t total_blocks = info.size / info.erasesize;
    uint32_t pages_per_block = info.erasesize / info.writesize;
    uint32_t bad_blocks = 0;
    uint32_t ecc_fail_pages = 0;
    uint32_t read_err_pages = 0;

    struct mtd_ecc_stats st0;
    memset(&st0, 0, sizeof(st0));
    ioctl(fd, ECCGETSTATS, &st0);

    for (uint32_t b = 0; b < total_blocks; b++) {
        loff_t blk_off = (loff_t)b * (loff_t)info.erasesize;
        int is_bad = ioctl(fd, MEMGETBADBLOCK, &blk_off);
        if (is_bad > 0) {
            bad_blocks++;
            fprintf(stderr, "[DUMP-ECC] %s BADBLOCK block=%u offset=0x%08llx -> padded 0xFF (%u B)\n",
                    dev, b, (unsigned long long)blk_off, info.erasesize);
            write_all(STDOUT_FILENO, ff_block, info.erasesize);
            continue;
        }
        struct mtd_ecc_stats sb;
        memset(&sb, 0, sizeof(sb));
        ioctl(fd, ECCGETSTATS, &sb);
        uint32_t blk_ecc_fails = 0;
        for (uint32_t p = 0; p < pages_per_block; p++) {
            loff_t po = blk_off + (loff_t)p * (loff_t)info.writesize;
            struct mtd_ecc_stats p_before, p_after;
            memset(&p_before, 0, sizeof(p_before));
            memset(&p_after, 0, sizeof(p_after));
            ioctl(fd, ECCGETSTATS, &p_before);
            ssize_t r = pread(fd, pbuf, info.writesize, po);
            ioctl(fd, ECCGETSTATS, &p_after);
            if (p_after.failed > p_before.failed) {
                ecc_fail_pages += (p_after.failed - p_before.failed);
                blk_ecc_fails += (p_after.failed - p_before.failed);
            }
            if (r != (ssize_t)info.writesize) {
                read_err_pages++;
                if (blk_ecc_fails <= 4) {
                    fprintf(stderr, "[DUMP-ECC] %s READ-ERR block=%u page=%u offset=0x%08llx r=%zd errno=%d\n",
                            dev, b, p, (unsigned long long)po, r, (r < 0 ? errno : 0));
                }
                memset(pbuf, 0xFF, info.writesize);
            }
            write_all(STDOUT_FILENO, pbuf, info.writesize);
        }
        if (blk_ecc_fails > 0) {
            fprintf(stderr, "[DUMP-ECC] %s ECC-FAIL block=%u offset=0x%08llx failed_pages=%u\n",
                    dev, b, (unsigned long long)blk_off, blk_ecc_fails);
        }
    }

    struct mtd_ecc_stats st1;
    memset(&st1, 0, sizeof(st1));
    ioctl(fd, ECCGETSTATS, &st1);
    fprintf(stderr, "[DUMP-ECC-SUMMARY] %s total_bytes=%u bad_blocks=%u ecc_fail_pages=%u read_err_pages=%u ecc_corrected_delta=%u ecc_failed_delta=%u\n",
            dev, info.size, bad_blocks, ecc_fail_pages, read_err_pages,
            st1.corrected - st0.corrected, st1.failed - st0.failed);

    free(pbuf);
    free(ff_block);
    close(fd);
    return 0;
}

static int cmd_dump_raw_oob(const char *dev) {
    int fd = open_ro(dev);
    struct mtd_info_user info;
    memset(&info, 0, sizeof(info));
    if (ioctl(fd, MEMGETINFO, &info) < 0) die("MEMGETINFO");
    if (info.writesize == 0 || info.oobsize == 0) die("invalid mtd raw geometry");

    if (ioctl(fd, MTDFILEMODE, (void *)(uintptr_t)MTD_FILE_MODE_RAW) < 0) {
        die("ioctl(MTDFILEMODE, MTD_FILE_MODE_RAW)");
    }

    uint8_t *pbuf = malloc(info.writesize);
    uint8_t *obuf = malloc(info.oobsize);
    if (!pbuf || !obuf) die("malloc");

    uint64_t total_pages = (uint64_t)info.size / (uint64_t)info.writesize;
    uint64_t total_written = 0;

    for (uint64_t pg = 0; pg < total_pages; pg++) {
        loff_t po = (loff_t)(pg * (uint64_t)info.writesize);
        ssize_t r = pread(fd, pbuf, info.writesize, po);
        if (r != (ssize_t)info.writesize) {
            fprintf(stderr, "[DUMP-RAW] %s pread error page=%llu offset=0x%08llx r=%zd errno=%d\n",
                    dev, (unsigned long long)pg, (unsigned long long)po, r, (r < 0 ? errno : 0));
            free(pbuf);
            free(obuf);
            close(fd);
            return 1;
        }
        struct mtd_oob_buf oob;
        oob.start = (uint32_t)po;
        oob.length = info.oobsize;
        oob.ptr = obuf;
        if (ioctl(fd, MEMREADOOB, &oob) < 0) {
            fprintf(stderr, "[DUMP-RAW] %s MEMREADOOB error page=%llu offset=0x%08llx errno=%d\n",
                    dev, (unsigned long long)pg, (unsigned long long)po, errno);
            free(pbuf);
            free(obuf);
            close(fd);
            return 1;
        }
        write_all(STDOUT_FILENO, pbuf, info.writesize);
        write_all(STDOUT_FILENO, obuf, info.oobsize);
        total_written += (uint64_t)info.writesize + (uint64_t)info.oobsize;
    }

    fprintf(stderr, "[DUMP-RAW-SUMMARY] %s pages=%llu total_bytes=%llu (writesize=%u oobsize=%u)\n",
            dev, (unsigned long long)total_pages, (unsigned long long)total_written, info.writesize, info.oobsize);

    free(pbuf);
    free(obuf);
    close(fd);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s {audit|dump-ecc <dev>|dump-raw-oob <dev>}\n", argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "audit") == 0) {
        return cmd_audit(1);
    }
    if (strcmp(argv[1], "dump-ecc") == 0 && argc >= 3) {
        return cmd_dump_ecc(argv[2]);
    }
    if (strcmp(argv[1], "dump-raw-oob") == 0 && argc >= 3) {
        return cmd_dump_raw_oob(argv[2]);
    }
    fprintf(stderr, "Unknown command: %s\n", argv[1]);
    return 2;
}
