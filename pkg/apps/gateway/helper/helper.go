// Package helper is a site's helper: the privileged process beside the node
// that holds the privileges the node does not. It makes the intake — the
// virtual interface the packets a site's devices send toward the network
// enter — and starts the node with the interface's descriptor inherited, as
// the node's own user, so the node holds no privilege from its first
// instruction and the descriptor is the whole seam between the two for the
// site's packets. The helper runs none of the node's work and holds no key,
// no address, and no certificate of the node; it imports nothing of the node
// but the seam, which a walk test holds it to. Which of a site's packets the
// kernel sends into the intake is the host's own routing to say.
package helper
