#pragma once

#include <QIcon>

// Icons are drawn with QPainter so the application has no image assets to ship.
namespace icons {

QIcon app(bool active = true);
QIcon proxyServers();
QIcon rules();
QIcon nameResolution();
QIcon checker();
QIcon capture();
QIcon play();
QIcon pause();
QIcon lock();
QIcon disconnect();
QIcon endProcess();
QIcon endProcessTree();
QIcon chain();
QIcon proxy();
QIcon proxyService();
QIcon ipBlacklist();
QIcon direct();
QIcon block();
QIcon profile();
QIcon arrowUp();
QIcon arrowDown();
QIcon certificate();
QIcon copy();
QIcon reset();

} // namespace icons
