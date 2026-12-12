/**
 * Lenora Security screen: runs the scan one check at a time (no time-outs on slow hosts) and fixes the selected
 * findings one by one, then scans again.
 */
( function () {
	'use strict';

	var data = window.lenoraSecurity;

	if ( ! data ) {
		return;
	}

	var results = document.getElementById( 'lenora-sec-results' );
	var progress = document.getElementById( 'lenora-sec-progress' );
	var scanButton = document.getElementById( 'lenora-sec-scan' );

	function format( text ) {
		var args = Array.prototype.slice.call( arguments, 1 );
		var i = 0;

		return text.replace( /%(\d+\$)?[sd]/g, function ( match, position ) {
			var index = position ? parseInt( position, 10 ) - 1 : i++;

			return String( args[ index ] );
		} );
	}

	function post( params ) {
		var body = new FormData();

		body.append( 'nonce', data.nonce );
		Object.keys( params ).forEach( function ( key ) {
			body.append( key, params[ key ] );
		} );

		return fetch( data.ajax, { method: 'POST', body: body, credentials: 'same-origin' } ).then( function ( response ) {
			return response.json();
		} );
	}

	function setProgress( share, text ) {
		progress.hidden = false;
		progress.querySelector( '.lenora-sec__bar span' ).style.width = Math.round( share * 100 ) + '%';
		progress.querySelector( '.lenora-sec__status' ).textContent = text;
	}

	function scan() {
		var checks = Object.keys( data.checks );
		var index = 0;

		scanButton.disabled = true;

		function next() {
			var check = checks[ index ];

			setProgress( index / checks.length, format( data.text.scanning, data.checks[ check ] ) );

			return post( { action: 'lenora_security_scan', check: check } ).then( function ( reply ) {
				if ( ! reply || ! reply.success ) {
					throw new Error( 'scan' );
				}

				index++;

				if ( reply.data.done ) {
					setProgress( 1, '' );
					progress.hidden = true;
					results.innerHTML = reply.data.html;
					scanButton.disabled = false;
					bindForm();

					return;
				}

				return next();
			} );
		}

		next().catch( function () {
			setProgress( 0, data.text.error );
			scanButton.disabled = false;
		} );
	}

	function bindForm() {
		var form = document.getElementById( 'lenora-sec-fix-form' );

		if ( ! form ) {
			return;
		}

		form.addEventListener( 'submit', function ( event ) {
			event.preventDefault();

			var ids = Array.prototype.map.call( form.querySelectorAll( 'input[name="ids[]"]:checked' ), function ( input ) {
				return input.value;
			} );
			var logout = form.querySelector( 'input[name="logout"]' ).checked;
			var log = document.getElementById( 'lenora-sec-log' );

			if ( ! ids.length ) {
				window.alert( data.text.none );

				return;
			}

			if ( ! window.confirm( data.text.confirm ) ) {
				return;
			}

			form.querySelectorAll( 'button, input' ).forEach( function ( element ) {
				element.disabled = true;
			} );
			log.hidden = false;
			log.innerHTML = '';

			var index = 0;

			function next() {
				if ( index >= ids.length ) {
					setProgress( 1, data.text.done );

					return ( logout ? post( { action: 'lenora_security_fix', logout: 1 } ) : Promise.resolve() ).then( function () {
						if ( logout ) {
							window.location.reload();

							return;
						}

						scan();
					} );
				}

				var id = ids[ index ];
				var label = form.querySelector( 'input[value="' + CSS.escape( id ) + '"]' ).closest( 'label' ).querySelector( '.lenora-sec__title' ).textContent;

				setProgress( index / ids.length, format( data.text.fixing, index + 1, ids.length, label ) );

				return post( { action: 'lenora_security_fix', id: id } ).then( function ( reply ) {
					var item = document.createElement( 'li' );
					var ok = reply && reply.success && reply.data.ok;

					item.className = ok ? 'is-ok' : 'is-failed';
					item.textContent = label + ' — ' + ( reply && reply.data && reply.data.message ? reply.data.message : data.text.error );
					log.appendChild( item );
					index++;

					return next();
				} );
			}

			next().catch( function () {
				setProgress( 0, data.text.error );
			} );
		} );
	}

	// Automatic clean: each request does a few seconds of work and reports how far it is.
	function runAuto() {
		var box = document.getElementById( 'lenora-sec-auto' );
		var failures = 0;

		if ( ! box ) {
			return;
		}

		var bar = box.querySelector( '.lenora-sec__bar span' );
		var status = box.querySelector( '.lenora-sec__status' );

		function next() {
			post( { action: 'lenora_security_auto' } ).then( function ( reply ) {
				if ( ! reply || ! reply.success ) {
					throw new Error( 'auto' );
				}

				failures = 0;
				bar.style.width = reply.data.percent + '%';

				if ( 'running' !== reply.data.status ) {
					status.textContent = data.text.finished;
					window.location.reload();

					return;
				}

				if ( reply.data.text ) {
					status.textContent = reply.data.text;
				}

				window.setTimeout( next, 800 );
			} ).catch( function () {
				// A slow step (reinstalling WordPress) can time out here while it still finishes on the server.
				failures++;
				window.setTimeout( next, failures > 5 ? 15000 : 3000 );
			} );
		}

		next();
	}

	if ( data.auto ) {
		runAuto();
	}

	if ( scanButton ) {
		scanButton.addEventListener( 'click', scan );
		bindForm();
	}
}() );
