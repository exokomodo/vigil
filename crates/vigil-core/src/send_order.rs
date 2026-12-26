//! Which waiting reports the next heartbeat carries, when there are more than fit in one.
//!
//! They wait in a list, the oldest first, until an answer acknowledges them. Usually that is the next answer, and the
//! oldest go first. If the clock refuses the time of an answer, the server may have them or not. They then stay in the
//! list, those that never went out go first, and the rest of the room is for the others in turn.

use std::ops::Range;

use serde::{Deserialize, Serialize};

/// How far the reports in a list went out.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendOrder {
    /// This many at the front went out, and no answer acknowledged them.
    gone: usize,
    /// Which of those goes out again next.
    again: usize,
}

impl SendOrder {
    /// The places in a list of `len` of the at most `room` reports to send now, in the order of the list.
    #[must_use]
    pub fn next(&self, len: usize, room: usize) -> Vec<usize> {
        let new = self.never_sent(len, room);
        let mut places = self.repeated(room - new.len());
        places.sort_unstable();
        places.extend(new);
        places
    }

    /// Whether some of the `len` reports in the list never went out.
    #[must_use]
    pub const fn has_never_sent(&self, len: usize) -> bool {
        self.gone < len
    }

    /// What [`Self::next`] said for the same `len` and `room` went out, and stays in the list.
    pub fn keep(&mut self, len: usize, room: usize) {
        let new = self.never_sent(len, room);
        if let Some(last) = self.repeated(room - new.len()).last() {
            self.again = last + 1;
        }
        self.gone = new.end;
        if self.again >= self.gone {
            self.again = 0;
        }
    }

    /// The report at `place` left the list.
    pub const fn remove(&mut self, place: usize) {
        if place < self.gone {
            self.gone -= 1;
        }
        if place < self.again {
            self.again -= 1;
        }
    }

    fn never_sent(&self, len: usize, room: usize) -> Range<usize> {
        let gone = self.gone.min(len);
        gone..len.min(gone + room)
    }

    fn repeated(&self, room: usize) -> Vec<usize> {
        let in_turn = (self.again..self.gone).chain(0..self.again);
        in_turn.take(room).collect()
    }
}

/// Take the reports at `places`, which rise, out of `list`.
pub fn take_out<T>(list: &mut Vec<T>, order: &mut SendOrder, places: &[usize]) {
    for &place in places.iter().rev() {
        order.remove(place);
    }
    let mut place = 0;
    list.retain(|_| {
        place += 1;
        places.binary_search(&(place - 1)).is_err()
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_a_refused_answer_the_oldest_go_first() {
        let mut order = SendOrder::default();
        let mut list: Vec<u32> = (0..7).collect();
        let mut sent = Vec::new();
        while !list.is_empty() {
            let places = order.next(list.len(), 3);
            sent.push(places.iter().map(|&at| list[at]).collect::<Vec<_>>());
            take_out(&mut list, &mut order, &places);
        }
        assert_eq!(sent, [vec![0, 1, 2], vec![3, 4, 5], vec![6]]);
        assert_eq!(order, SendOrder::default());
    }

    #[test]
    fn what_never_went_out_comes_first_and_the_rest_takes_turns() {
        let mut order = SendOrder::default();
        let mut send = |len| {
            let places = order.next(len, 3);
            order.keep(len, 3);
            places
        };
        assert_eq!(send(5), [0, 1, 2]);
        assert_eq!(send(5), [0, 3, 4]);
        assert_eq!(send(5), [1, 2, 3]);
        // A new report goes with the next heartbeat, whatever else waits.
        assert_eq!(send(6), [0, 4, 5]);
        assert_eq!(send(6), [1, 2, 3]);
        assert_eq!(send(6), [0, 4, 5]);
    }

    #[test]
    fn an_answer_takes_out_what_it_covers_and_nothing_else() {
        let mut order = SendOrder::default();
        let mut list: Vec<u32> = (0..6).collect();
        order.keep(6, 4);
        let places = order.next(6, 4);
        assert_eq!(places, [0, 1, 4, 5]);
        take_out(&mut list, &mut order, &places);
        assert_eq!(list, [2, 3]);
        assert!(!order.has_never_sent(2));
        list.push(6);
        assert_eq!(order.next(3, 1), [2]);
        assert_eq!(order.next(3, 4), [0, 1, 2]);
    }

    #[test]
    fn a_report_that_makes_room_moves_nobody_out_of_turn() {
        let mut order = SendOrder::default();
        order.keep(4, 2);
        order.keep(4, 3);
        assert_eq!(order, SendOrder { gone: 4, again: 1 });
        order.remove(0);
        assert_eq!(order.next(4, 2), [0, 3]);
    }
}
