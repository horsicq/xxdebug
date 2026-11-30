/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Backend lookup; each engine is compiled only where it can work. */
#include "../xxdebug_internal.h"

#if !defined(XXDEBUG_HAVE_WINDOWS)
const xxdebug_backend *xxdebug_backend_windows(void)
{
    return NULL;
}
#endif

#if !defined(XXDEBUG_HAVE_MACOS)
const xxdebug_backend *xxdebug_backend_macos(void)
{
    return NULL;
}
#endif

#if !defined(XXDEBUG_HAVE_LINUX)
const xxdebug_backend *xxdebug_backend_linux(void)
{
    return NULL;
}
#endif

#if !defined(XXDEBUG_HAVE_EMUL)
const xxdebug_backend *xxdebug_backend_emul(void)
{
    return NULL;
}
#endif

const xxdebug_backend *xxdebug_backend_native(void)
{
#if defined(XXDEBUG_HAVE_WINDOWS)
    return xxdebug_backend_windows();
#elif defined(XXDEBUG_HAVE_LINUX)
    return xxdebug_backend_linux();
#elif defined(XXDEBUG_HAVE_MACOS)
    return xxdebug_backend_macos();
#else
    return NULL;
#endif
}
