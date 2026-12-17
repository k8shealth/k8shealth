package health

import (
	"net"
	"strconv"
	"time"
)

// Established sockets per remote ip:port, for the database "connection load" facts: how many sockets this pod holds to a
// database now and the most it held in the last sockWindow minutes. Small and fixed per remote (one ring of
// sockWindow counters); a remote not seen for the whole window is dropped. Reading never changes anything.

const sockWindow = 5 // minutes kept

type sockStat struct {
	scanNo uint32            // scan that last counted this remote; older than the current one means 0 now
	now    int32             // sockets in that scan
	minute int64             // minute of the newest ring slot
	ring   [sockWindow]int32 // highest count per minute, slot = minute % sockWindow
}

// countSockets adds n sockets for remote in the current scan (called once per key; a remote can have several keys).
func (s *ConnectionScanner) countSockets(remote string, n int32, at time.Time) {
	st := s.socks[remote]
	if st == nil {
		st = &sockStat{minute: at.Unix() / 60}
		s.socks[remote] = st
	}
	if st.scanNo != s.scanNo {
		st.scanNo, st.now = s.scanNo, 0
	}
	st.now += n
	m := at.Unix() / 60
	if m-st.minute >= sockWindow { // nothing kept is still inside the window
		st.ring, st.minute = [sockWindow]int32{}, m
	}
	for st.minute < m { // minutes that passed without a higher count: clear their slots
		st.minute++
		st.ring[st.minute%sockWindow] = 0
	}
	if st.now > st.ring[m%sockWindow] {
		st.ring[m%sockWindow] = st.now
	}
}

// pruneSockets drops remotes that have not been seen for the whole window.
func (s *ConnectionScanner) pruneSockets(at time.Time) {
	m := at.Unix() / 60
	for k, st := range s.socks {
		if st.scanNo != s.scanNo && m-st.minute >= sockWindow {
			delete(s.socks, k)
		}
	}
}

// CountTo returns the sockets from this pod to ip:port now and the highest count in the last 5 minutes.
func (s *ConnectionScanner) CountTo(ip string, port int) (now, peak int) {
	return s.countToAt(ip, port, time.Now())
}

func (s *ConnectionScanner) countToAt(ip string, port int, at time.Time) (now, peak int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := s.socks[net.JoinHostPort(ip, strconv.Itoa(port))]
	if st == nil {
		return 0, 0
	}
	if st.scanNo == s.scanNo {
		now = int(st.now)
	}
	m := at.Unix() / 60
	for i := int64(0); i < sockWindow; i++ {
		if mm := m - i; mm <= st.minute && mm > st.minute-sockWindow {
			if v := int(st.ring[mm%sockWindow]); v > peak {
				peak = v
			}
		}
	}
	return now, peak
}
