#ifndef C2_PLATFORM_LINUX_SLEEPMASK_H
#define C2_PLATFORM_LINUX_SLEEPMASK_H

/* In-process Linux sleep mask. The provider keeps its own executing pages
 * unmasked, encrypts agent images, heap and thread stacks, sleeps, restores
 * them and returns. It runs only after the agent's tracked workers have
 * quiesced. */
int c2_linux_sleepmask_available(void);
int c2_linux_sleepmask_sleep(unsigned seconds);

#endif /* C2_PLATFORM_LINUX_SLEEPMASK_H */
