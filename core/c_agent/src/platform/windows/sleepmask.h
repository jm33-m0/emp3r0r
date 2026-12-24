#ifndef C2_WINDOWS_SLEEPMASK_H
#define C2_WINDOWS_SLEEPMASK_H

/*
 * In-process Windows sleep mask.
 *
 * The mask encrypts the agent image, separate code/data allocations and
 * tracked CRT heap with a fresh key while the main thread sleeps, using the
 * timer-queue/NtContinue chain popularised by Ekko and used by Havoc
 * (SleepObf). The timer thread runs only system DLL routines while the image
 * is encrypted; the main thread restores original protections and wakes once
 * the image is decrypted again.
 */
int c2_win_sleepmask_available(void);
int c2_win_sleepmask_sleep(unsigned seconds);

#endif /* C2_WINDOWS_SLEEPMASK_H */
